# sing-box

The universal proxy platform.

[![Packaging status](https://repology.org/badge/vertical-allrepos/sing-box.svg)](https://repology.org/project/sing-box/versions)

## Documentation

https://sing-box.sagernet.org

## Inbound TLS

```json
{
  "inbounds": [
    {
      "type": "trojan",
      "tag": "trojan-in",
      "tls": {
        "enabled": true,
        "server_name": "sekai.love",
        "certificate_path": "cert.pem",
        "key_path": "key.key",
        "reject_unknown_sni": true
      }
    },
    {
      "type": "anytls",
      "tag": "anytls-in",
      "tls": {
        "enabled": true,
        "server_names": [
          "sagernet.sekai.love",
          "sekai.love"
        ],
        "certificate_path": "cert.pem",
        "key_path": "key.key",
        "reject_unknown_sni": true
      }
    }
  ]
}
```

Reject unknown SNI: If the server name of a connection does not match `server_name` or any domain in `server_names`
(certificate SANs are not checked), it will be rejected.

拒绝未知 SNI：如果连接的 server name 与 `server_name` 或 `server_names` 中显式配置的域名不符（不检查证书 SAN），则拒绝连接。

## Dialer

```json
{
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct",
      "tcp_keep_alive": "5m",
      "tcp_keep_alive_interval": "75s",
      "tcp_keep_alive_count": 0,
      "disable_tcp_keep_alive": false
    }
  ]
}
```

TCP Keep alive options.

## URLTest Fallback 支持

按照**可用性**和**顺序**选择出站

可用：指 URL 测试存在有效结果

配置示例：
```
{
    "tag": "fallback",
    "type": "urltest",
    "outbounds": [
        "A",
        "B",
        "C"
    ],
    "fallback": {
        "enabled": true, // 开启 fallback
        "max_delay": "200ms" // 可选配置
        // 若某节点可用，但是延迟超过 max_delay，则认为该节点不可用，淘汰忽略该节点，继续匹配选择下一个节点
        // 但若所有节点均不可用，但是存在被 max_delay 规则淘汰的节点，则选择延迟最低的被淘汰节点
    }
}
```
以上配置为例子：
1. 当 A, B, C 都可用时，优选选择 A。当 A 不可用时，优选选择 B。当 A, B 都不可用时，选择 C，若 C 也不可用，则返回第一个出站：A
2. (配置了 max_delay) 当 A, C 都不可用，B 延迟超过 200ms 时（在第一轮选择时淘汰，被认为是不可用节点），则选择 B

For extended features

- Providers: [中文](https://ref1nd.github.io/sing-box-docs/zh-Hans/docs/configuration/provider/), [English](https://ref1nd.github.io/sing-box-docs/en/docs/configuration/provider/)

## URLTest

Can use http3 (URL scheme: `quic` `http3` `h3`).

## DNS

### TCP

```json
{
  "dns": {
    "servers": [
      {
        "type": "tcp",
        "tag": "cloudlfare-tcp",
        "server": "1.1.1.1",
        "server_port": "53",
        "reuse": true
      }
    ]
  }
}
```

- `reuse`: Reuse TCP connection.

## Speedtest

A speedtest protocol invited by Hysteria 2.

Client:

```shell
sing-box -c config.json tools speedtest --outbound "proxy"
```

Server:

Supported: AnyTLS, HTTP, Hysteria2, mixed, shadowsocks, socks, trojan, TUIC, Juicity, VLESS, VMess.

```json
{
  "inbounds": [
    {
      "type": "anytls",
      "speedtest": "allow"
    }
  ]
}
```

## ShadowQUIC

Build with `with_quic,with_utls`. Put the inbound on the server and the outbound on the client. Replace the example addresses and credentials. The outbound JLS `iv` matches the inbound `username`, which is also available to `auth_user` route rules.

```json
{
  "inbounds": [
    {
      "type": "shadowquic",
      "listen": "::",
      "listen_port": 443,
      "tls": {
        "enabled": true,
        "server_name": "example.org",
        "jls": {
          "enabled": true,
          "users": [{ "username": "alice", "password": "replace-me" }],
          "fallback": {
            "server": "127.0.0.1",
            "server_port": 8443,
            "rate_limit": 8000000,
            "idle_timeout": "1m"
          }
        }
      },
      "fec": { "rx": {} }
    }
  ],
  "outbounds": [
    {
      "type": "shadowquic",
      "server": "192.0.2.1",
      "server_port": 443,
      "tls": {
        "enabled": true,
        "server_name": "example.org",
        "jls": { "enabled": true, "iv": "alice", "password": "replace-me" }
      },
      "hop_interval": "30s",
      "hop_interval_jitter": "5s",
      "fec": { "tx": { "adaptive": true, "n": 20, "k": 16 } }
    }
  ]
}
```

- The server generates a self-signed certificate by default. To supply a certificate and key, use inline PEM in `certificate` and `key` or set `certificate_path` and `key_path`. On the client, `certificate` or `certificate_path` adds trusted CA certificates.
- Omit `tls.jls.fallback` to disable forwarding. For a UDP fallback upstream, `rate_limit` is in bits per second per direction (zero means unlimited) and `idle_timeout` defaults to 60 seconds. Standard dial fields are supported.
- `hop_interval` changes the client's local UDP port. Jitter adds a random delay up to `hop_interval_jitter`.
- `fec.tx` and `fec.rx` control local sending and receiving independently. Omit a direction to disable it. An empty object negotiates defaults. Set `n` and `k` together (1 ≤ k < n ≤ 255), or use `redundancy` as a repair fraction with optional `n`. With `initial`, configure matching dimensions on both peers. `adaptive` allows reducing redundancy. `flush_timeout` takes whole milliseconds, e.g. `"10ms"`.
- Both ends support `enable_mtu_black_hole_detection` and `mtu_black_hole_threshold`.

## SunnyQUIC

Build with `with_quic`. Use standard TLS with a certificate valid for the client’s `server_name`. Place the inbound and outbound on separate hosts. The inbound accepts `auth_timeout` and uses `username` for `auth_user` route rules.

```json
{
  "inbounds": [
    {
      "type": "sunnyquic",
      "listen": "::",
      "listen_port": 443,
      "users": [{ "username": "alice", "password": "replace-me" }],
      "max_paths": 2,
      "tls": {
        "enabled": true,
        "certificate_path": "cert.pem",
        "key_path": "key.pem"
      }
    }
  ],
  "outbounds": [
    {
      "type": "sunnyquic",
      "server": "192.0.2.1",
      "server_port": 443,
      "username": "alice",
      "password": "replace-me",
      "tls": { "enabled": true, "server_name": "example.org" },
      "max_paths": 2,
      "extra_paths": [{ "server": "192.0.2.2", "server_port": 443 }]
    }
  ]
}
```

`max_paths` counts the primary path and supports up to 16 paths. The client infers the count from `extra_paths` when unset. Each extra path must reach the same server instance. It inherits the main address, port and dial settings unless overridden. Use `bind_interface`, `inet4_bind_address` or `inet6_bind_address` to select a local path.

### Options shared by ShadowQUIC and SunnyQUIC

- Both protocols default to ALPN `h3`. Outbounds use UDP datagrams by default. Set `udp_over_stream` to true for stream transport. Inbounds accept both modes and support `udp_timeout`.
- `congestion_control` accepts `bbr` (default), `cubic`, `new_reno` (also `new-reno`) and `brutal`. With `brutal`, an optional `brutal` object configures `bandwidth` (bit/s), `min_window` (bytes), `cwnd_gain`, `min_ack_rate`, `min_sample_count` and `ack_compensate`.
- Enable `zero_rtt_handshake` on both ends to allow early data on resumed connections. Early data may be replayed.
- Both ends accept `idle_timeout`, `keep_alive_period`, `stream_receive_window`, `connection_receive_window`, `max_concurrent_streams`, `initial_packet_size`, `min_packet_size`, `disable_path_mtu_discovery` and `udp_gso`.

## Juicity

Powered by [dyhkwong/sing-juicity](https://github.com/dyhkwong/sing-juicity).

_Note: Not support pin sha256_

```json5
{
  "inbounds": [
    {
      "type": "juicity",
      "tag": "juicity-in",
      "listen": "::",
      "listen_port": 443,
      "users": [
        {
          "name": "dyhkwong",
          "uuid": "1e50e0d5-54a6-515b-a2f3-316d50b5ef7c",
          "password": "sing-juicity"
        }
      ],
      "auth_timeout": "3s",
      "tls": {
        "enabled": true
      }
    }
  ],
  "outbounds": [
    {
      "type": "juicity",
      "tag": "juicity-out",
      "server": "example.com",
      "server_port": 443,
      "uuid": "1e50e0d5-54a6-515b-a2f3-316d50b5ef7c",
      "password": "sing-juicity",
      "tls": {
        "enabled": true
      }
    }
  ]
}
```

## VLESS

Add encryption and decryption. 

```shell
sing-box generate vless-enc

sing-box generate vless-enc -m # ML-KEM-768
```

```json5
{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-in",
      "decryption": "mlkem768x25519plus.native.600s.qEjiFe8d_WUw8LGe8VH8GnEPLxiHNqT1honkCkSXE2M"
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "vless-out",
      "encryption": "mlkem768x25519plus.native.0rtt.JytWZyE79E7RlfntZG4DZb3o5czP37tBo9icrKgGEDk"
    }
  ]
}
```

You can set environment `SING_VMESS_ENCRYPTION_DISABLE_AES` = `1` to disable AES.

## Rule

```json5
{
  "route": {
    "rules": {
      "time_range": [
        "12:00:00-14:00:00",
        "22:00:00-07:00:00", // Can cross a day.
      ],
      "time_zone": "Asia/Shanghai"
    }
  }
}
```

- `time_range` Listable. This function can restrict your kids' internet access.
- `time_zone` Time zone for `time_range`. List see <https://en.wikipedia.org/wiki/List_of_tz_database_time_zones#List>. If empty, the behavior is nearly undefined.(Usually uses local or UTC)

For extended features

- Providers: [中文](./docs/configuration/provider/index.zh.md), [English](./docs/configuration/provider/index.md)

## gRPC

### multimode

**Requirement: `with_grpc`**

```json
{
  "outbound": [
    {
      "tag": "vless_grpc",
      "type": "vless",
      "transport": {
        "type": "grpc",
        "multi_mode": true
      }
    }
  ]
}
```

## naiveproxy

```json5
{
  "inbounds": [
    {
      "type": "naive",
      "tag": "naive-in",
      "tolerate_unpadding": true,
      "fallback_url": "https://sing-box.org",
      "fallback_http_client": {}
    }
  ]
}
```

* **tolerate_unpadding**: Allow unpadding connections (Normal HTTP proxy).
* **fallback_url** and **fallback_http_client**: URL to fallback and HTTP client to forward request.
  If `fallback_url` scheme is `file` or empty, fallback to local fs.

# easyconnect

市面上流行的 EasyConnect 实现基本上均源于 [NJUConnect](https://github.com/lyc8503/NJUConnect) 的逆向实现。
然而，此实现仅针对旧版服务端，新版服务端 (`7.6.x`) 进行了较大的破坏性变更，与此不兼容。

运行原版太流氓，docker 版太重，遂自行逆向。 此实现仅针对笔者使用的服务器进行逆向适配，不适合所有环境。

推荐的使用方式：放入 selector 管理并开启 `on_demand`，要用的时候再选中 + DNS prefer 自动管理 DNS。以下是自用的配置示例：

```json5
{
  "dns": {
    "server": [
      {
        "type": "easyconnect",
        "tag": "dns-easyconnect",
        "endpoint": "ep-easyconnect"
      }
    ],
    "rules": [
      {
        "preferred_by": "dns-easyconnect",
        "server": "dns-easyconnect"
      }
    ]
  },
  "endpoints": [
    {
      "type": "easyconnect",
      "tag": "ep-easyconnect",
      "server": "vpn.example.com",
      "username": "SangFor with Geedge",
      "password": "Srun and Venustech",
      "device": "windows", // 必填
      "language": "zh_CN",
      "on_demand": true
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct-out"
    },
    {
      "type": "selector",
      "tag": "selector-easyconnect",
      "outbounds": [
        "direct",
        "ep-easyconnect"
      ]
    }
  ],
  "route": {
    "rules": [
      {
        // 放在 sniff 前可以走 pre-match
        "preferred_by": "ep-endpoint",
        "outbound": "selector-easyconnect"
      }
    ]
  }
}
```

## License

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```