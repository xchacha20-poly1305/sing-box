package log

import (
	"compress/gzip"
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service/filemanager"
)

const (
	backupTimeFormat = "2006-01-02T15-04-05.000"
	compressSuffix   = ".gz"
)

type rotationConfig struct {
	maxSize    int64
	maxBackups int
	maxAge     time.Duration
	compress   bool
}

func parseRotationConfig(options *option.LogRotationOptions) (*rotationConfig, error) {
	if options == nil {
		return nil, nil
	}
	maxSize := options.MaxSize.Value()
	if maxSize == 0 {
		return nil, E.New("log rotation requires max_size > 0")
	}
	if maxSize > math.MaxInt64 {
		return nil, E.New("log rotation max_size overflows int64")
	}
	if options.MaxBackups < 0 {
		return nil, E.New("log rotation max_backups must be >= 0")
	}
	if options.MaxAge < 0 {
		return nil, E.New("log rotation max_age must be >= 0")
	}
	return &rotationConfig{
		maxSize:    int64(maxSize),
		maxBackups: options.MaxBackups,
		maxAge:     options.MaxAge.Build(),
		compress:   options.Compress,
	}, nil
}

type rotatingFileWriter struct {
	ctx        context.Context
	filePath   string
	dir        string
	prefix     string
	ext        string
	maxSize    int64
	maxBackups int
	maxAge     time.Duration
	compress   bool

	access sync.Mutex
	file   *os.File
	size   int64
	closed bool

	maintainCh chan struct{}
	closeCh    chan struct{}
	waitGroup  sync.WaitGroup
	timeFunc   func() time.Time
}

type backupFile struct {
	name       string
	timestamp  time.Time
	compressed bool
}

func newRotatingFileWriter(ctx context.Context, filePath string, config *rotationConfig) (*rotatingFileWriter, error) {
	base := filepath.Base(filePath)
	extension := filepath.Ext(base)
	if extension == base {
		extension = ""
	}
	prefix := strings.TrimSuffix(base, extension) + "-"

	timeFunc := ntp.TimeFuncFromContext(ctx)
	if timeFunc == nil {
		timeFunc = time.Now
	}
	writer := &rotatingFileWriter{
		ctx:        ctx,
		filePath:   filePath,
		dir:        filepath.Dir(filePath),
		prefix:     prefix,
		ext:        extension,
		maxSize:    config.maxSize,
		maxBackups: config.maxBackups,
		maxAge:     config.maxAge,
		compress:   config.compress,
		maintainCh: make(chan struct{}, 1),
		closeCh:    make(chan struct{}),
		timeFunc:   timeFunc,
	}
	if err := writer.openExistingOrNew(); err != nil {
		return nil, err
	}
	if writer.needsMaintenance() {
		writer.waitGroup.Go(writer.maintainLoop)
	}
	return writer, nil
}

func (w *rotatingFileWriter) needsMaintenance() bool {
	return w.compress || w.maxBackups > 0 || w.maxAge > 0
}

func (w *rotatingFileWriter) openExistingOrNew() error {
	file, err := filemanager.OpenFile(w.ctx, w.filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	w.file = file
	w.size = info.Size()
	return nil
}

func (w *rotatingFileWriter) Write(p []byte) (int, error) {
	w.access.Lock()
	defer w.access.Unlock()

	if w.closed {
		return 0, os.ErrClosed
	}
	if w.file == nil {
		if err := w.openExistingOrNew(); err != nil {
			return 0, err
		}
	}
	writeLen := int64(len(p))
	if w.size > 0 && w.size+writeLen > w.maxSize {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingFileWriter) Close() error {
	w.access.Lock()
	if w.closed {
		w.access.Unlock()
		return nil
	}
	w.closed = true
	var err error
	if w.file != nil {
		err = w.file.Close()
		w.file = nil
	}
	close(w.closeCh)
	w.access.Unlock()

	w.waitGroup.Wait()
	return err
}

func (w *rotatingFileWriter) rotate() error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			w.file = nil
			return err
		}
		w.file = nil
	}

	backupPath := w.nextBackupPath()
	if err := filemanager.Rename(w.ctx, w.filePath, backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = w.openExistingOrNew()
		return err
	}

	newFile, err := filemanager.OpenFile(w.ctx, w.filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	w.file = newFile
	w.size = 0
	w.triggerMaintain()
	return nil
}

func (w *rotatingFileWriter) nextBackupPath() string {
	now := w.timeFunc().Local()
	for {
		name := w.prefix + now.Format(backupTimeFormat) + w.ext
		candidate := filepath.Join(w.dir, name)
		if !w.pathExists(candidate) && !w.pathExists(candidate+compressSuffix) {
			return candidate
		}
		now = now.Add(time.Millisecond)
	}
}

func (w *rotatingFileWriter) pathExists(path string) bool {
	_, err := filemanager.Stat(w.ctx, path)
	return err == nil
}

func (w *rotatingFileWriter) triggerMaintain() {
	if !w.needsMaintenance() {
		return
	}
	select {
	case w.maintainCh <- struct{}{}:
	default:
	}
}

func (w *rotatingFileWriter) maintainLoop() {
	for {
		select {
		case <-w.maintainCh:
			w.maintain()
		case <-w.closeCh:
			select {
			case <-w.maintainCh:
				w.maintain()
			default:
			}
			return
		}
	}
}

func (w *rotatingFileWriter) maintain() {
	entries, err := filemanager.ReadDir(w.ctx, w.dir)
	if err != nil {
		return
	}

	var backups []backupFile
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		timestamp, compressed, loaded := w.parseBackupName(entry.Name())
		if !loaded {
			continue
		}
		backups = append(backups, backupFile{
			name:       entry.Name(),
			timestamp:  timestamp,
			compressed: compressed,
		})
	}
	if len(backups) == 0 {
		return
	}

	slices.SortFunc(backups, func(a, b backupFile) int {
		if cmp := b.timestamp.Compare(a.timestamp); cmp != 0 {
			return cmp
		}
		return strings.Compare(b.name, a.name)
	})

	var kept []backupFile
	var toRemove []backupFile

	if w.maxBackups > 0 && len(backups) > w.maxBackups {
		kept = backups[:w.maxBackups]
		toRemove = append(toRemove, backups[w.maxBackups:]...)
	} else {
		kept = backups
	}

	if w.maxAge > 0 {
		cutoff := w.timeFunc().Add(-w.maxAge)
		remaining := kept[:0]
		for _, backup := range kept {
			if backup.timestamp.Before(cutoff) {
				toRemove = append(toRemove, backup)
			} else {
				remaining = append(remaining, backup)
			}
		}
		kept = remaining
	}

	for _, backup := range toRemove {
		_ = filemanager.Remove(w.ctx, filepath.Join(w.dir, backup.name))
	}

	if w.compress {
		for _, backup := range kept {
			if backup.compressed {
				continue
			}
			srcPath := filepath.Join(w.dir, backup.name)
			dstPath := srcPath + compressSuffix
			_ = compressFile(w.ctx, srcPath, dstPath)
		}
	}
}

func (w *rotatingFileWriter) parseBackupName(name string) (time.Time, bool, bool) {
	if !strings.HasPrefix(name, w.prefix) {
		return time.Time{}, false, false
	}
	rest := name[len(w.prefix):]
	var compressed bool
	switch {
	case strings.HasSuffix(rest, w.ext+compressSuffix):
		compressed = true
		rest = rest[:len(rest)-len(w.ext)-len(compressSuffix)]
	case strings.HasSuffix(rest, w.ext):
		rest = rest[:len(rest)-len(w.ext)]
	default:
		return time.Time{}, false, false
	}
	timestamp, err := time.ParseInLocation(backupTimeFormat, rest, time.Local)
	if err != nil {
		return time.Time{}, false, false
	}
	return timestamp, compressed, true
}

func compressFile(ctx context.Context, srcPath string, dstPath string) error {
	srcFile, err := filemanager.Open(ctx, srcPath)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	tmpPath := dstPath + ".tmp"
	dstFile, err := filemanager.OpenFile(ctx, tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}

	gzipWriter := gzip.NewWriter(dstFile)
	_, copyErr := bufio.Copy(gzipWriter, srcFile)
	gzipCloseErr := gzipWriter.Close()
	fileCloseErr := dstFile.Close()
	if err := E.Errors(copyErr, gzipCloseErr, fileCloseErr); err != nil {
		_ = filemanager.Remove(ctx, tmpPath)
		return err
	}

	if err := filemanager.Rename(ctx, tmpPath, dstPath); err != nil {
		_ = filemanager.Remove(ctx, tmpPath)
		return err
	}
	_ = srcFile.Close()
	return filemanager.Remove(ctx, srcPath)
}
