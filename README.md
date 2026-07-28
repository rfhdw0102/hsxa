# Banner 指纹识别系统

基于 Golang 的 Banner 指纹识别系统，接收网络扫描原始数据（IP、端口、Banner），自动识别对应的协议、软件名称、版本及操作系统提示。采用 Client-Server 架构，支持 Docker Compose 一键部署。

## 快速开始

### Docker Compose（推荐）

```bash
# 1. 启动 Server
docker compose up -d

# 2. 执行识别任务
docker compose run --rm client --server http://server:8080 /app/data/input.json
```

### 本地运行

```bash
# 1. 启动 Server
go run ./cmd/server

# 2. 执行识别任务
go run ./cmd/client --server http://localhost:8080 data/input.json
```

## 项目结构

```
awesomeProject1/
├── cmd/
│   ├── server/main.go              # Server 入口
│   └── client/main.go              # Client CLI 入口
├── internal/
│   ├── engine/
│   │   ├── engine.go               # 引擎核心：规则加载与匹配调度
│   │   ├── matcher.go              # 关键词筛选 + 正则提取 + 置信度计算
│   │   ├── result.go               # 数据结构定义
│   │   └── engine_test.go          # 引擎单元测试
│   ├── server/
│   │   ├── handler.go              # HTTP 路由与中间件
│   │   └── handler_test.go         # Server 单元测试
│   └── client/
│       └── runner.go               # Client 请求与输出逻辑
├── rules/
│   └── fingerprints.yaml           # 指纹规则配置
├── data/
│   └── input.json                  # 示例输入
├── docker-compose.yml
├── Dockerfile.server
├── Dockerfile.client
├── go.mod
└── go.sum
```

## API

### POST /fingerprint

批量指纹识别。

**请求体：**

```json
{
  "targets": [
    {"ip": "1.2.3.4", "port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"},
    {"ip": "1.2.3.5", "port": 80, "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"}
  ]
}
```

**响应体（200）：**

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
    },
    {
      "ip": "1.2.3.5",
      "port": 80,
      "protocol": "HTTP",
      "product": "nginx",
      "version": "1.24.0",
      "os_hint": "",
      "confidence": 0.90
    }
  ]
}
```

**响应字段说明：**

| 字段 | 类型 | 说明 |
|------|------|------|
| `ip` | string | 来源 IP，原样返回 |
| `port` | int | 端口号，原样返回 |
| `protocol` | string | 协议名称，无法识别时为 `"unknown"` |
| `product` | string | 产品 / 软件名称，无法识别时为空 |
| `version` | string | 版本号，无法识别时为空 |
| `os_hint` | string | 操作系统提示，无法识别时为空 |
| `confidence` | float | 置信度，范围 0.0 ~ 1.0 |

**错误响应：**

| 状态码 | 场景 | 响应体 |
|--------|------|--------|
| 400 | JSON 格式错误 | `{"error": "invalid JSON: ..."}` |
| 413 | 单次请求超过 1000 条 | `{"error": "batch size exceeds limit of 1000"}` |
| 405 | 请求方法不为 POST | `{"error": "only POST is allowed"}` |

### GET /health

健康检查。

**响应体（200）：**

```json
{"status": "ok", "rules_loaded": 21}
```

## 目前已支持的协议

| 协议 | 产品 / 软件 | Banner 特征 |
|------|------------|------------|
| SSH | OpenSSH | `SSH-2.0-OpenSSH_` 前缀 |
| SSH | Dropbear | `SSH-2.0-dropbear_` 前缀 |
| HTTP | nginx | `Server: nginx/` |
| HTTP | Apache | `Server: Apache/` |
| HTTP | Jetty | `Server: Jetty(` |
| MySQL | MySQL | `mysql_native_password` / `caching_sha2_password` |
| Redis | Redis | `redis_version:` / `-NOAUTH` |
| FTP | vsFTPd | `vsFTPd` |
| FTP | ProFTPD | `ProFTPD` |
| FTP | Pure-FTPd | `Pure-FTPd` |
| FTP | Microsoft FTP | `Microsoft FTP Service` |

未匹配到任何规则的 Banner 将返回 `protocol: "unknown"`，服务不会报错或崩溃。

## 匹配策略

1. **关键词初筛** — 遍历所有规则的 `keywords` 字段，Banner 中包含任一关键词即视为候选规则
2. **优先级排序** — 候选规则按 `priority` 降序排列，精确规则（如 `SSH-2.0-OpenSSH`）优先级高于通用规则
3. **正则精确提取** — 依次尝试正则匹配，命中后通过命名捕获组 `(?P<name>)` 提取版本号、产品名、操作系统
4. **置信度计算** — 基于 `confidence_base` ± 调整值，产品和版本完整匹配 +0.05，仅匹配协议 0.5，完全未知 0.0
5. **兜底分类** — 正则未匹配但有关键词命中时，protocol 字段仍可填入对应协议名，confidence 降为 0.5
6. **未知返回** — 所有匹配均失败时返回 `protocol: "unknown"`, `confidence: 0.0`

## 扩展指纹规则

编辑 `rules/fingerprints.yaml`，按协议分组添加规则：

```yaml
protocols:
  postgresql:
    - keywords: ["PostgreSQL"]
      regex: 'PostgreSQL\s+(?P<version>[\d.]+)'
      product: "PostgreSQL"
      confidence_base: 0.9
      priority: 10
```

- **keywords** — 触发本规则所需包含的关键词（AND 逻辑）
- **regex** — 正则表达式，支持命名捕获组 `version`、`product`、`os`
- **product** — 产品名称，支持 `${product}` 模板变量
- **os_hint** — 操作系统提示，支持 `${os}` 模板变量
- **confidence_base** — 基础置信度
- **priority** — 优先级，数字越大越优先匹配

修改规则后重启 Server 或通过 Docker volume 挂载后重载。

## 配置

Server 通过环境变量配置：

| 环境变量 | 默认值 | 说明 |
|----------|--------|------|
| `RULES_PATH` | `/app/rules/fingerprints.yaml` | 指纹规则文件路径 |
| `LISTEN_ADDR` | `:8080` | HTTP 监听地址 |

Client 通过命令行参数配置：

```
banner-client [--server <url>] <input.json>
```

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--server` | `http://localhost:8080` | Server 地址 |
| `<input.json>` | (必填) | 待识别的目标文件路径 |

## 输入文件格式

JSON 数组，每个元素包含 `ip`、`port`、`banner` 三个字段：

```json
[
  {"ip": "1.2.3.4", "port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"},
  {"ip": "1.2.3.5", "port": 80, "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"},
  {"ip": "1.2.3.6", "port": 443, "banner": "HTTP/1.1 200 OK\r\nServer: Apache/2.4.57"}
]
```

## 容错设计

- 单个目标缺少字段或 Banner 为空 → 该条返回 `unknown`，不影响同批次其他目标
- 单条 Banner 超长（> 64KB）→ 截断处理
- 规则文件缺失或正则语法错误 → Server 启动时 fast-fail 并输出具体错误
- HTTP 请求 panic → 全局 recover 中间件捕获，返回 500 不崩溃
- Server 优雅关闭 → 收到 SIGTERM/SIGINT 后等待现有请求完成（最多 10 秒）

## 运行测试

```bash
# 运行所有单元测试
go test ./internal/...

# 带详细输出
go test -v ./internal/...
```

## 技术栈

- **语言**：Go 1.22+
- **依赖**：`gopkg.in/yaml.v3`（YAML 解析）
- **HTTP 框架**：标准库 `net/http`
- **日志**：`log/slog`
- **容器化**：Docker 多阶段构建 + Docker Compose
- **基础镜像**：`alpine:3.20`
