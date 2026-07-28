# Banner 指纹识别系统 — 设计文档

**日期:** 2026-07-28
**状态:** 待评审

---

## 1. 目标

开发一个基于 Golang 的 Banner 指纹识别系统，接收网络扫描原始数据（ip、port、banner），识别对应的协议、软件名称、版本及操作系统提示。系统采用 Client-Server 架构，通过 Docker Compose 一键启动。

---

## 2. 架构

```
┌─────────────┐     POST /fingerprint      ┌──────────────────────────┐
│   Client    │ ──── JSON request ──────▶  │         Server           │
│  (CLI 工具)  │ ◀─── JSON response ──────  │  ┌────────────────────┐  │
│             │                             │  │   Fingerprint      │  │
│ 读取本地     │                             │  │   Engine           │  │
│ JSON 文件   │     GET /health              │  │                    │  │
└─────────────┘                             │  │ rules.yaml ──▶ 匹配 │  │
                                            │  └────────────────────┘  │
                                            └──────────────────────────┘
```

- **Server**: HTTP 服务，加载指纹规则，提供 `/fingerprint` 和 `/health` 两个接口。
- **Client**: 独立 CLI 程序，读取本地 JSON 文件，发送请求到 Server，格式化展示结果。
- **规则文件**: YAML 格式外部配置，通过 Docker volume 只读挂载到 Server。

---

## 3. 目录结构

```
awesomeProject1/
├── cmd/
│   ├── server/main.go
│   └── client/main.go
├── internal/
│   ├── engine/
│   │   ├── engine.go           # 引擎主逻辑（加载规则、匹配）
│   │   ├── matcher.go          # 关键词 + 正则混合匹配器
│   │   ├── classifier.go       # 协议分类器
│   │   └── result.go           # 结果结构体
│   ├── server/
│   │   └── handler.go          # HTTP handler，中间件
│   └── client/
│       └── runner.go           # Client 请求与输出逻辑
├── rules/
│   └── fingerprints.yaml      # 指纹规则配置
├── data/
│   └── input.json              # Client 示例输入
├── docker-compose.yml
├── Dockerfile.server
├── Dockerfile.client
├── go.mod
└── go.sum
```

---

## 4. 数据模型与 API

### POST /fingerprint

**Request:**
```json
{
  "targets": [
    {"ip": "1.2.3.4", "port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"},
    {"ip": "1.2.3.5", "port": 80, "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"}
  ]
}
```

**Response (200):**
```json
{
  "results": [
    {
      "ip": "1.2.3.4",
      "port": 22,
      "protocol": "SSH",
      "product": "OpenSSH",
      "version": "8.9p1",
      "os_hint": "Ubuntu",
      "confidence": 0.95
    }
  ]
}
```

**Response (400):** JSON 解析失败时返回 `{"error": "invalid JSON: ..."}`。

**Response (413):** 单次请求超过 1000 条时返回。

### GET /health

```json
{"status": "ok", "rules_loaded": 42}
```

### 字段说明

| 字段 | 类型 | 说明 |
|------|------|------|
| ip | string | 来源 IP，透传 |
| port | int | 端口号，透传 |
| protocol | string | 协议名，无法识别时填 "unknown" |
| product | string | 产品/软件名，无法识别时为空 |
| version | string | 版本号，无法识别时为空 |
| os_hint | string | 操作系统提示，无法识别时为空 |
| confidence | float | 置信度 0.0~1.0 |

### Confidence 计算规则

- 完全精确匹配（产品+版本+OS）= 0.95
- 匹配产品+版本（无 OS）= 0.9
- 仅匹配产品 = 0.7
- 仅匹配协议 = 0.5
- 完全未知 = 0.0

Confidence 由 `confidence_base` ± 调整值得出，上限 1.0，下限 0.0。

---

## 5. 指纹匹配引擎

### 5.1 匹配策略：关键词初筛 + 正则精确提取

```
banner 输入
    │
    ▼
┌──────────────────────┐
│ 1. 关键词快速扫描      │   遍历所有规则的 keywords，banner 包含任一关键词即命中
└──────┬───────────────┘
       │
       ▼
┌──────────────────────┐
│ 2. 按 priority 排序   │   命中规则按优先级降序排列
└──────┬───────────────┘
       │
       ▼
┌──────────────────────┐
│ 3. 逐条正则匹配        │   第一条正则匹配成功即返回，提取命名捕获组
└──────┬───────────────┘
       │
       ▼
┌──────────────────────┐
│ 4. 计算 confidence    │   confidence_base ± 调整
└──────┬───────────────┘
       │
       ▼
  无命中 → protocol="unknown", confidence=0.0
```

### 5.2 规则文件格式 (fingerprints.yaml)

```yaml
protocols:
  ssh:
    - keywords: ["SSH-2.0-OpenSSH"]
      regex: "SSH-2.0-OpenSSH_(?P<version>[\\d.]+p\\d+)(?:\\s+(?P<os>\\S+))?"
      product: "OpenSSH"
      os_hint: "${os}"
      confidence_base: 0.9
      priority: 10
    - keywords: ["SSH-2.0-"]
      regex: "SSH-2.0-(?P<product>\\S+)_(?P<version>[\\S]+)"
      product: "${product}"
      os_hint: ""
      confidence_base: 0.8
      priority: 5

  http:
    - keywords: ["Server:"]
      regex: "Server:\\s*nginx/(?P<version>[\\d.]+)"
      product: "nginx"
      confidence_base: 0.9
      priority: 10
    - keywords: ["Server:"]
      regex: "Server:\\s*Apache/(?P<version>[\\d.]+)"
      product: "Apache"
      confidence_base: 0.9
      priority: 10
    - keywords: ["Server:"]
      regex: "Server:\\s*Jetty\\((?P<version>[\\d.]+)"
      product: "Jetty"
      confidence_base: 0.9
      priority: 10

  mysql:
    - keywords: ["mysql_native_password", "caching_sha2_password"]
      regex: "(?P<version>[\\d]+\\.[\\d]+\\.[\\d]+)"
      product: "MySQL"
      confidence_base: 0.85
      priority: 10

  redis:
    - keywords: ["-NOAUTH", "redis_version"]
      regex: "redis_version:(?P<version>[\\d.]+)"
      product: "Redis"
      confidence_base: 0.9
      priority: 10

  ftp:
    - keywords: ["vsFTPd"]
      regex: "vsFTPd\\s+(?P<version>[\\d.]+)"
      product: "vsFTPd"
      confidence_base: 0.9
      priority: 10
    - keywords: ["ProFTPD"]
      regex: "ProFTPD\\s+(?P<version>[\\d.a-z]+)"
      product: "ProFTPD"
      confidence_base: 0.9
      priority: 10
    - keywords: ["Pure-FTPd"]
      regex: "Pure-FTPd\\s*(?P<version>[\\S]+)"
      product: "Pure-FTPd"
      confidence_base: 0.9
      priority: 10
    - keywords: ["220", "FTP"]
      regex: ""
      product: ""
      confidence_base: 0.4
      priority: 1
```

### 5.3 协议兜底分类

即使正则匹配失败，关键词扫描也可用于 protocol 字段的兜底判定。例如 banner 包含 `SSH-2.0-` 但正则没匹配上版本，protocol 仍填 `SSH`，confidence 降至 0.5。

---

## 6. 须识别的协议与软件

| 协议 | 产品 | Banner 特征 |
|------|------|------------|
| SSH | OpenSSH | `SSH-2.0-OpenSSH_<version>` |
| SSH | Dropbear | `SSH-2.0-dropbear_<version>` |
| HTTP | nginx | `Server: nginx/<version>` |
| HTTP | Apache | `Server: Apache/<version>` |
| HTTP | Jetty | `Server: Jetty(<version>)` |
| MySQL | MySQL | 二进制握手包中的版本字符串 |
| Redis | Redis | `-NOAUTH` / `redis_version:<version>` |
| FTP | vsFTPd | `vsFTPd <version>` |
| FTP | ProFTPD | `ProFTPD <version>` |
| FTP | Pure-FTPd | `Pure-FTPd <version>` |

---

## 7. 容错与错误处理

### 7.1 输入层

- JSON 解析失败 → 400 `{"error": "invalid JSON: ..."}`
- 单个 target 缺少 ip/port/banner → 该条返回 `unknown`，其余正常处理
- banner 为空字符串 → 正常走匹配流程，返回 `unknown`
- 批量上限 1000 条 → 超过返回 413
- 单条 banner 超过 64KB → 截断处理

### 7.2 引擎层

- 规则文件缺失 → Server 启动 fatal 退出
- 规则中正则编译失败 → Server 启动时报错退出，指明具体哪条规则
- 匹配时正则 panic → `recover()` 捕获，该条返回 `unknown`

### 7.3 Server 层

- HTTP 读超时 30s，处理超时 60s
- 全局 panic recover 中间件 → 500 而不崩
- 优雅关闭：SIGTERM/SIGINT，等现有请求完成最多 10s

### 7.4 Client 层

- 文件不存在/不可读 → stderr + 退出码 1
- Server 不可达 → stderr + 退出码 1
- Server 返回非 200 → stderr + 退出码 1

---

## 8. 测试策略

| 测试类型 | 覆盖范围 |
|----------|---------|
| 单元测试 | engine 包：规则加载、关键词筛选、正则匹配、confidence 计算、unknown 兜底 |
| 单元测试 | classifier 包：各协议特征识别 |
| 单元测试 | handler 包：JSON 解析、批量限制、panic recover |
| 集成测试 | Server 端到端：启动 server → POST /fingerprint → 验证响应 |
| 边界测试 | 空输入、超长 banner、缺少字段、规则文件缺协议类型 |

测试数据使用硬编码的样本 banner（覆盖所有协议），不依赖网络。

---

## 9. Docker 与部署

### 9.1 镜像构建

- 多阶段构建：`golang:1.22-alpine` 编译 → `alpine:3.20` 运行
- 非 root 运行：USER 1000:1000
- Server 暴露 8080 端口
- Client 镜像支持接收命令行参数

### 9.2 使用方式

```bash
# 启动 Server
docker compose up -d

# 运行 Client
docker compose run --rm client --server http://server:8080 /data/input.json

# 或本地直接跑
go run ./cmd/client --server http://localhost:8080 data/input.json
```

### 9.3 配置项

| 环境变量 | 默认值 | 说明 |
|----------|--------|------|
| RULES_PATH | /app/rules/fingerprints.yaml | 指纹规则文件路径 |
| LISTEN_ADDR | :8080 | Server 监听地址 |
| READ_TIMEOUT | 30s | HTTP 读超时 |
| WRITE_TIMEOUT | 60s | HTTP 写超时 |
| MAX_BATCH_SIZE | 1000 | 单次请求最大条数 |

---

## 10. 非功能需求

- Go 1.22+，使用标准库 `net/http`，不引入第三方 HTTP 框架
- 规则文件使用 `gopkg.in/yaml.v3`
- 所有 public 函数有 godoc 注释
- 代码行长度不超过 120 字符
- 日志使用 `log/slog`
