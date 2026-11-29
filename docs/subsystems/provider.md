# AI 服务

用户在「设置 → AI 服务」保存供应商连接，为助手和转写润色选择模型及备用连接。对话支持 DeepSeek、OpenAI、Anthropic、Gemini 和兼容协议等供应商；媒体与语音用途只接入 MOSS。生图、媒体理解、单人语音、多人对白、音色设计、长音频转写和 Live 由[媒体与素材库](docs/subsystems/media.md)与[语音](docs/subsystems/voice.md)调用，`vision` 只有配置，尚未接入执行。

## 管什么，不管什么

| 管 | 不管（谁管） |
|---|---|
| 连接的名称、开关、钥匙更新规则与默认用途 | `settings.json` 的读写与锁（[设置](docs/subsystems/setting.md)） |
| 供应商模型目录、能力标签、连接验证、音色查询和用途校验 | 生成、上传和下载（[媒体任务](docs/subsystems/media.md)） |
| 脱敏的公共状态、配置版本冲突 | 编码农机的登录、模型和凭据（[档案和农机](docs/subsystems/agent.md)） |

DeepSeek 可以作为连接，也可由启动配置提供默认钥匙。对话路由与跨供应商备用规则见[设置](docs/subsystems/setting.md#对话路由和数据接收方)。

## 在哪

| 位置 | 职责 |
|---|---|
| `crates/server/src/provider.rs` | `Provider`：状态、整组配置校验、目录和验证；拒绝将非 MOSS 连接用于固定目的地的媒体客户端 |
| `crates/server/src/setting.rs` | `Use` 定义用途；`Providers::moss_account` 和 `moss_account_on` 在执行前检查媒体账号的供应商和目的地 |
| `crates/server/src/note/media/vendor.rs` | MOSS 的 HTTP 调用（生图、语音、文件、理解），响应进门即解码 |
| `crates/protocol/src/contract/provider.rs`、`packages/protocol/src/provider/` | 公共形状和接口（Rust 为源，TS 形状由它生成） |
| `apps/mac/ui/features/provider/` | `/settings/models` 的连接与默认用途表单 |

接口清单见 [capabilities.md](docs/reference/capabilities.md)（`provider.*`）。

## 模型和不变量

- **配置只有一份**：`settings.json` 的 `providers` 存 `revision`、`connections`、十个用途的绑定和备用策略；读进来是 `Providers`/`Connection` 结构体，钥匙是 `Secret`（打印只出末四位）。连接有稳定 ID、名称、`adapter`、开关、钥匙和可选 API 地址，最多 32 条。
- **整组修改检查版本**：请求带读到的 `revision`，对不上就拒；写盘失败不改内存和版本。
- **钥匙更新三个动作**：省略 `key` 保留，非空字符串替换，`null` 清除。
- **用途引用有效连接**：绑定的连接必须存在、开着、有钥匙；删、停、清钥匙时用户要在同一次修改里改绑，服务端不自动换账号。
- **媒体账号与目的地一致**：八个媒体用途只接受 `adapter=moss`，API 地址须省略或为 `https://api.mosi.cn/v1`。媒体客户端固定请求此地址，不支持自定义媒体代理。主绑定与备用绑定都执行这项校验；模型能力标签不能代替适配器实现。
- **媒体模型是闭集**：媒体用途只接受 `Use::models` 中的稳定 ID 和官方快照。对话与润色按供应商目录能力校验；无目录时保留自定义模型支持。
- **执行前再检查**：语音验证、Live、听写、媒体任务、音色克隆和任务恢复都检查实际账号。旧设置里不合规的绑定会停止执行，不自动改用另一家供应商的钥匙。媒体页面若仍展示其他供应商的能力模型，服务端会拒绝保存该绑定。
- **一次任务冻结账号**：执行中的媒体请求使用开始时取得的账号。恢复任务重新校验连接的供应商、地址和钥匙指纹；账号变化后拒绝继续。
- **查询绑定版本**：模型目录和音色查询带连接 ID 与 revision，前后版本不一致都拒。连接验证会保存目录、能力和验证状态；目录不代表账号对每个模型都有调用权限。
- **保存不推理、不探测**：配置完整只表示字段齐全；不自动验证钥匙或调付费模型。

## 为什么这样

- **Provider 管选择，Setting 管存储**：用途被多种能力共用；配置留在一个原子写的文件里，不设第二个存储。
- **整组配置加版本**：用户能在一次保存里先解绑再删除，引用校验不会有中间失效状态。
- **执行器限定接收方**：媒体客户端没有其他供应商的协议实现。运行时校验让旧配置或绕过表单写入的配置也不能把钥匙与音频送到错误目的地。

## 怎么验证

- `crates/server/tests/provider.rs`：不对的连接修改被拒、非 MOSS 媒体绑定及备用绑定被拒、旧配置的运行时检查、保留钥匙、跟着 revision 走。
- `crates/server/tests/voice.rs`：旧配置的错误账号不能进入实时语音和转写客户端。
- `crates/server/src/note/media/job.rs`：克隆和恢复任务拒绝外部供应商账号，记录的网络请求数为零。
- `crates/server/tests/setting.rs`：语音厂商的钥匙只给提示，就绪状态跟着连接走。
