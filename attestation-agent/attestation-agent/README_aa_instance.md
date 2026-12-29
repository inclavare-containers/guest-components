# AA Instance 配置说明

## 概述

配置 `aa_instance.instance_type` 后，AA 在初始化时将实例信息写入 `/run/attestation-agent/instance_info/instance_info.json`。此功能需要 AA 启用 `instance_info` 编译特性，不依赖心跳开关。

## KBS 审计

AA 发起 KBS 认证（`POST /kbs/v0/attest`）时，以及 AA 和 CDH 取密（`GET /kbs/v0/resource/...`）时，客户端都会读取该文件，通过 `AAInstanceInfo` 请求头上报实例信息。文件不可读或内容无效时，客户端会省略这个请求头，继续发送请求。

同机 RPM 部署无需额外配置。分容器部署时，请将 AA 的 `/run/attestation-agent/instance_info` 目录只读挂载到 CDH 容器的相同路径。只共享 AA 的 RPC 套接字无法传递该文件。

Trustee Gateway 优先将实例上报的 `ip` 记为客户端 IP。缺少 `ip` 时，网关使用该次请求的网络来源地址。

## 配置选项

在配置文件中添加 `[aa_instance]` 段落：

```toml
[aa_instance]

# AA实例类型（目前支持 "aliyun_ecs" / "aliyun_eas"）
instance_type = "aliyun_ecs"

[aa_instance.heartbeat]

# 是否启用心跳功能（可选，默认为 false）
enabled = true

# Trustee服务器URL（可选，如果不设置将从环境变量TRUSTEE_URL获取）
trustee_url = "https://trustee-server.example.com"

# 心跳间隔，以分钟为单位（可选，默认为 5）
interval_minutes = 3
```

### 配置参数说明

- `instance_type` (可选): 字符串，指定AA实例的类型。当前支持的值：
  - `"aliyun_ecs"`: 阿里云ECS实例
  - `"aliyun_eas"`: 阿里云EAS实例

#### heartbeat 子配置
- `enabled` (可选): 布尔值，指定是否启用心跳功能。默认为 `false`。
- `trustee_url` (可选): 字符串，Trustee服务器的URL。如果不设置，将从环境变量 `TRUSTEE_URL` 获取。
- `interval_minutes` (可选): 数字，心跳发送间隔，以分钟为单位。默认为 `5` 分钟。

## 功能说明

1. **初始化时获取实例信息**: 当 AttestationAgent 对象初始化时，如果配置了 `instance_type`，系统会：
   - 调用相应的实例信息获取模块
   - 获取当前运行环境的实例信息
   - 将获取到的信息写入 `instance_info.json`

2. **心跳功能**: 如果启用了 `aa_instance.heartbeat.enabled`，系统会：
   - 按配置的间隔（默认5分钟）向TRUSTEE服务器发送心跳请求
   - URL获取优先级：环境变量 `TRUSTEE_URL` > 配置文件 `trustee_url`
   - API路径: `/aa-instance/heartbeat`, 此API由Trustee Gateway提供
   - 在 `AAInstanceInfo` 请求头中携带实例信息文件的内容
   - 如果心跳失败，记录警告日志但不影响服务运行

3. **错误处理**: 如果获取实例信息失败（例如不在相应的云环境中），系统会：
   - 记录警告日志
   - 继续正常初始化，不影响其他功能

## 支持的实例类型

### aliyun_ecs

获取阿里云ECS实例的元数据信息，包括：
- 实例ID (instance_id)
- 实例名称 (instance_name)
- 账户ID (owner_account_id)
- 镜像ID (image_id)
- 实例 IP (`ip`)，优先使用弹性公网 IP，其次使用私网 IP

如果 ECS 元数据服务不可用，AA 会尝试获取本机的实例信息和 IPv4 地址。

### aliyun_eas

从环境变量读取EAS实例信息，包括：
- 模型ID (eas_model_id) - 环境变量 `EAS_MODEL_ID`
- 实例ID (eas_instance_id) - 环境变量 `EAS_INSTANCE_ID`
- Pod名称 (eas_pod_name) - 环境变量 `POD_NAME`

如果环境变量未设置，则对应字段为空字符串。EAS 实例信息不包含 `ip` 字段。

## 使用示例

```toml
# 完整配置示例
[token_configs]
# ... 其他token配置 ...

[eventlog_config]
eventlog_algorithm = "sha384"
init_pcr = 17
enable_eventlog = false

[aa_instance]
instance_type = "aliyun_ecs"

[aa_instance.heartbeat]
enabled = true
trustee_url = "https://trustee-server.example.com"
interval_minutes = 3
```

## 环境变量

- `TRUSTEE_URL`: trustee gateway URL
- `EAS_MODEL_ID`: EAS模型ID（aliyun_eas）
- `EAS_INSTANCE_ID`: EAS实例ID（aliyun_eas）
- `POD_NAME`: EAS Pod名称（aliyun_eas）
