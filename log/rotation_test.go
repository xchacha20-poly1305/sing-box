package log

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/byteformats"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/stretchr/testify/require"
)

func mustMemoryBytes(t *testing.T, s string) *byteformats.MemoryBytes {
	t.Helper()
	var memoryBytes byteformats.MemoryBytes
	require.NoError(t, memoryBytes.UnmarshalJSON([]byte(`"`+s+`"`)))
	return &memoryBytes
}

func readGzipFile(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer file.Close()
	gzipReader, err := gzip.NewReader(file)
	require.NoError(t, err)
	defer gzipReader.Close()
	data, err := io.ReadAll(gzipReader)
	require.NoError(t, err)
	return string(data)
}

func listBackupFiles(t *testing.T, dir string, activeName string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if name != activeName {
			names = append(names, name)
		}
	}
	return names
}

func TestRotatingFileWriterBasicAndNaming(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "box.log")

	writer, err := newRotatingFileWriter(t.Context(), logPath, &rotationConfig{
		maxSize: 10,
	})
	require.NoError(t, err)

	baseTime := time.Date(2027, 1, 1, 19, 30, 0, 0, time.Local)
	writer.timeFunc = func() time.Time {
		return baseTime
	}

	// First write fits in 10 bytes.
	n, err := writer.Write([]byte("123456\n"))
	require.NoError(t, err)
	require.Equal(t, 7, n)

	// Second write pushes over 10 bytes -> rotates first file, writes to fresh file.
	n, err = writer.Write([]byte("abcdef\n"))
	require.NoError(t, err)
	require.Equal(t, 7, n)

	// Same millisecond burst -> rotates again without overwriting previous backup.
	n, err = writer.Write([]byte("uvwxyz\n"))
	require.NoError(t, err)
	require.Equal(t, 7, n)

	require.NoError(t, writer.Close())

	active, err := os.ReadFile(logPath)
	require.NoError(t, err)
	require.Equal(t, "uvwxyz\n", string(active))

	backups := listBackupFiles(t, dir, "box.log")
	require.Len(t, backups, 2)
	require.Contains(t, backups, "box-2027-01-01T19-30-00.000.log")
	require.Contains(t, backups, "box-2027-01-01T19-30-00.001.log")

	b1, err := os.ReadFile(filepath.Join(dir, "box-2027-01-01T19-30-00.000.log"))
	require.NoError(t, err)
	require.Equal(t, "123456\n", string(b1))

	b2, err := os.ReadFile(filepath.Join(dir, "box-2027-01-01T19-30-00.001.log"))
	require.NoError(t, err)
	require.Equal(t, "abcdef\n", string(b2))
}

func TestRotatingFileWriterStartupExistingAndOversized(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sing-box") // no extension

	// Pre-populate file already >= maxSize (10 bytes).
	require.NoError(t, os.WriteFile(logPath, []byte("0123456789"), 0o644))

	writer, err := newRotatingFileWriter(t.Context(), logPath, &rotationConfig{
		maxSize: 10,
	})
	require.NoError(t, err)

	// First write triggers rotation of pre-existing file, then writes oversized entry intact.
	oversized := "this-single-log-entry-is-much-longer-than-max-size\n"
	n, err := writer.Write([]byte(oversized))
	require.NoError(t, err)
	require.Equal(t, len(oversized), n)
	require.NoError(t, writer.Close())

	active, err := os.ReadFile(logPath)
	require.NoError(t, err)
	require.Equal(t, oversized, string(active))

	backups := listBackupFiles(t, dir, "sing-box")
	require.Len(t, backups, 1)
	require.True(t, strings.HasPrefix(backups[0], "sing-box-"))
	oldData, err := os.ReadFile(filepath.Join(dir, backups[0]))
	require.NoError(t, err)
	require.Equal(t, "0123456789", string(oldData))
}

func TestRotatingFileWriterMaxBackupsAndCompress(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")

	writer, err := newRotatingFileWriter(t.Context(), logPath, &rotationConfig{
		maxSize:    10,
		maxBackups: 2,
		compress:   true,
	})
	require.NoError(t, err)

	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.Local)
	writer.timeFunc = func() time.Time {
		now = now.Add(time.Second)
		return now
	}

	// Write 5 entries of 8 bytes each -> 4 rotations, 1 active file.
	for i := range 5 {
		_, err := fmt.Fprintf(writer, "line-%02d\n", i)
		require.NoError(t, err)
	}
	// Close waits for background compression and cleanup.
	require.NoError(t, writer.Close())

	active, err := os.ReadFile(logPath)
	require.NoError(t, err)
	require.Equal(t, "line-04\n", string(active))

	backups := listBackupFiles(t, dir, "app.log")
	require.Len(t, backups, 2)
	for _, name := range backups {
		require.True(t, strings.HasSuffix(name, ".log.gz"), "expected compressed backup, got %s", name)
	}

	// The two newest backups should contain line-03 and line-04.
	contents := []string{
		readGzipFile(t, filepath.Join(dir, backups[0])),
		readGzipFile(t, filepath.Join(dir, backups[1])),
	}
	require.ElementsMatch(t, []string{"line-02\n", "line-03\n"}, contents)
}

func TestRotatingFileWriterMaxAge(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "age.log")

	current := time.Date(2027, 1, 10, 12, 0, 0, 0, time.Local)
	oldBackup := "age-" + current.Add(-48*time.Hour).Format(backupTimeFormat) + ".log"
	recentBackup := "age-" + current.Add(-2*time.Hour).Format(backupTimeFormat) + ".log"
	unrelatedFile := "unrelated.log"

	require.NoError(t, os.WriteFile(filepath.Join(dir, oldBackup), []byte("old"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, recentBackup), []byte("recent"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, unrelatedFile), []byte("keep"), 0o644))

	writer, err := newRotatingFileWriter(t.Context(), logPath, &rotationConfig{
		maxSize: 5,
		maxAge:  24 * time.Hour,
	})
	require.NoError(t, err)
	writer.timeFunc = func() time.Time {
		return current
	}

	_, err = writer.Write([]byte("1234"))
	require.NoError(t, err)
	_, err = writer.Write([]byte("5678")) // triggers rotate + maintain
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	_, err = os.Stat(filepath.Join(dir, oldBackup))
	require.ErrorIs(t, err, os.ErrNotExist)

	_, err = os.Stat(filepath.Join(dir, recentBackup))
	require.NoError(t, err)

	_, err = os.Stat(filepath.Join(dir, unrelatedFile))
	require.NoError(t, err)
}

func TestRotatingFileWriterConcurrentWrites(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "concurrent.log")

	writer, err := newRotatingFileWriter(t.Context(), logPath, &rotationConfig{
		maxSize:    64,
		maxBackups: 5,
		compress:   true,
	})
	require.NoError(t, err)

	var waitGroup sync.WaitGroup
	for group := range 8 {
		waitGroup.Go(func() {
			for i := range 50 {
				_, _ = fmt.Fprintf(writer, "goroutine-%d-message-%03d\n", group, i)
			}
		})
	}
	waitGroup.Wait()
	require.NoError(t, writer.Close())

	backups := listBackupFiles(t, dir, "concurrent.log")
	require.LessOrEqual(t, len(backups), 5)
	for _, name := range backups {
		require.True(t, strings.HasSuffix(name, ".log.gz"))
	}
}

func TestLogNewRotationValidationAndFileManager(t *testing.T) {
	t.Parallel()

	// Invalid rotation config when output is a file path -> error.
	_, err := New(Options{
		Context: t.Context(),
		Options: option.LogOptions{
			Output:   filepath.Join(t.TempDir(), "test.log"),
			Rotation: &option.LogRotationOptions{},
		},
	})
	require.Error(t, err)

	_, err = New(Options{
		Context: t.Context(),
		Options: option.LogOptions{
			Output: filepath.Join(t.TempDir(), "test.log"),
			Rotation: &option.LogRotationOptions{
				MaxSize:    mustMemoryBytes(t, "1KB"),
				MaxBackups: -1,
			},
		},
	})
	require.Error(t, err)

	_, err = New(Options{
		Context: t.Context(),
		Options: option.LogOptions{
			Output: filepath.Join(t.TempDir(), "test.log"),
			Rotation: &option.LogRotationOptions{
				MaxSize: mustMemoryBytes(t, "1KB"),
				MaxAge:  badoption.Duration(-time.Second),
			},
		},
	})
	require.Error(t, err)

	// Output is stdout/stderr/empty -> rotation is silently ignored even if empty.
	for _, out := range []string{"", "stdout", "stderr"} {
		factory, err := New(Options{
			Context:       context.Background(),
			DefaultWriter: &bytes.Buffer{},
			Options: option.LogOptions{
				Output:   out,
				Rotation: &option.LogRotationOptions{},
			},
		})
		require.NoError(t, err)
		require.NoError(t, factory.Start())
		require.NoError(t, factory.Close())
	}

	// Relative output path resolved via filemanager.WithDefault.
	baseDir := t.TempDir()
	ctx := filemanager.WithDefault(t.Context(), baseDir, baseDir, os.Getuid(), os.Getgid())
	factory, err := New(Options{
		Context: ctx,
		Options: option.LogOptions{
			Output: "relative.log",
			Rotation: &option.LogRotationOptions{
				MaxSize:    mustMemoryBytes(t, "32B"),
				MaxBackups: 2,
				Compress:   true,
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, factory.Start())

	logger := factory.Logger()
	for i := range 10 {
		logger.Info("hello rotation message ", i)
	}
	require.NoError(t, factory.Close())

	_, err = os.Stat(filepath.Join(baseDir, "relative.log"))
	require.NoError(t, err)
	backups := listBackupFiles(t, baseDir, "relative.log")
	require.NotEmpty(t, backups)
	require.LessOrEqual(t, len(backups), 2)
}

func TestLogRotationOptionsJSON(t *testing.T) {
	t.Parallel()
	raw := `{
		"log": {
			"output": "box.log",
			"rotation": {
				"max_size": "10MB",
				"max_backups": 5,
				"max_age": "168h",
				"compress": true
			}
		}
	}`
	var options option.Options
	require.NoError(t, json.UnmarshalContext(t.Context(), []byte(raw), &options))
	require.NotNil(t, options.Log)
	require.NotNil(t, options.Log.Rotation)
	require.NotNil(t, options.Log.Rotation.MaxSize)
	require.Equal(t, uint64(10*1024*1024), options.Log.Rotation.MaxSize.Value())
	require.Equal(t, 5, options.Log.Rotation.MaxBackups)
	require.Equal(t, badoption.Duration(168*time.Hour), options.Log.Rotation.MaxAge)
	require.True(t, options.Log.Rotation.Compress)
}
