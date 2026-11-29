# 项目上下文检查与归档

本工具从明确的文件清单生成可复核的本地上下文 ZIP，适合先对代码片段做隐私检查，再交给人工决定是否用于模型辅助开发。

它使用 Python 3.11 及以上版本的标准库，无需安装第三方依赖。它不上传数据，不调用模型，不运行项目代码，不连接 PLC、消息队列或生产数据库。它是独立命令行工具，没有接入 VibeValley 的执行链；VibeValley 的直接联网、记忆、附件和引擎权限不会因此自动受到控制。

## 快速使用

在仓库根目录运行。示例只有合成代码，不含真实客户信息。输出文件必须不存在，且放在示例项目根目录之外。

Windows PowerShell：

```powershell
py -3 tools/project_guard/project_guard.py scan --root tools/project_guard/examples/project --policy tools/project_guard/examples/policy.json
py -3 tools/project_guard/project_guard.py pack --root tools/project_guard/examples/project --policy tools/project_guard/examples/policy.json --output context-demo.zip
py -3 tools/project_guard/project_guard.py verify --bundle context-demo.zip --policy tools/project_guard/examples/policy.json --project-id warehouse-simulation-demo
```

macOS 或 Linux 使用同样的参数，把 `py -3` 换成 `python3`。以上命令会输出中文 JSON 结果。返回码 `0` 表示本地规则通过；`2` 表示阻断或输入错误。通过不代表获得外发授权。

`pack` 返回 `bundle_sha256`。将它保存在独立可信的评审记录中，接收方可加上 `--expected-sha256` 参数核对该记录。不要把归档内的校验值当成外部可信记录。

## 处理顺序

1. 从项目根目录列出本次确实需要的相对文件路径。不支持通配符或目录递归打包。
2. 填写数据分类、用途和目的地。扫描器会拒绝重复字段、未知字段和超限配置。
3. 运行 `scan`。命中敏感规则时，只输出规则、相对路径与行号，不输出命中的内容。
4. 人工在项目副本中删除无关信息或制作真正脱敏的示例。工具不会自动替换文本后声称安全。
5. 运行 `pack`。工具将扫描时读取的同一份字节写入 ZIP，避免检查后再读到另一份内容。
6. 运行 `verify`。工具不解压到磁盘，核对项目、可信策略、成员清单、内容 SHA-256，并重新检查敏感内容。

## 策略格式

完整格式见 [示例策略](tools/project_guard/examples/policy.json)。全部字段都必须存在。

| 字段 | 要求 |
|---|---|
| `schema_version` | 固定为整数 `1` |
| `project_id` | 最长 64 字符的字母、数字、横线或下划线；不要包含客户名称或秘密 |
| `classification` | `public`、`internal`、`confidential`、`restricted`；后两类始终禁止打包，包括本地目的地 |
| `destination` | `local` 或 `approved-cloud`；这里只记录用途，不会产生网络请求 |
| `approved_provider` | 本地必须为 `null`；云用途填写组织已在外部流程核准的提供方标识 |
| `purpose` | 不超过 240 字符的无敏感信息用途 |
| `files` | 明确的相对文件路径数组，使用 `/`，禁止通配符、盘符、`..`、反斜线、NTFS 数据流及大小写冲突 |
| `limits` | 明确指定 `max_files`、`max_file_bytes`、`max_total_bytes`，均为正整数 |

工具固定上限为 128 个文件、单文件 1 MiB、总内容 8 MiB。策略只能降低上限。源文件只接受允许类型的 UTF-8 文本；二进制、归档、证书、数据库文件、`.env`、生产配置和敏感目录被拒绝。源文件、策略和归档中的链接、硬链接、Windows 目录联接及重解析点也被拒绝。

`approved_provider` 是已有外部审批的记录标识。工具不会检查企业合同或厂商账户，也不会自行批准外发。给策略填入该字段不产生真实审批。

## 敏感规则和限制

规则覆盖私钥、常见 GitHub/OpenAI/AWS 凭据形状、Bearer/JWT、密码赋值、常见 C# 连接串和 XML 配置密钥，以及邮箱、中国手机号、身份证候选和 IP 地址。规则命中即阻断，包括测试值和示例地址；需要人工判断后创建不含这些内容的合成材料，不提供忽略规则的开关。

它不认识所有秘密格式，也不能识别所有客户商业信息、业务语义、编码隐藏内容或图像隐私。文本检查通过不等于完成数据分级、客户授权、个人信息合规或跨境评估。不要通过改文件名、编码内容或降低分类规避阻断。

归档采用不压缩的标准 ZIP，使用固定成员、时间戳和文件权限。`verify` 只接受本工具的规范格式，拒绝压缩流、额外元数据、前置或尾随数据、重复成员、链接和超限内容。这样可以减少解析歧义及解压炸弹风险。它不会接受任意第三方 ZIP。

文件及清单 SHA-256 可以发现损坏和与可信摘要不一致的篡改，但不是数字签名。攻击者可以修改干净内容并重新计算归档内所有摘要。没有独立可信的 `--expected-sha256` 时，验证不能认证发布者；即使提供摘要，也需要保证摘要来源可信。

工具对文件描述符、大小、时间和路径身份做稳定性检查。在 POSIX 上逐级使用禁止跟随链接的目录句柄；Windows 使用重解析点、文件身份及前后状态检查。Windows 的路径查询与文件描述符查询可能对 `st_ctime_ns` 使用不同含义，因此跨这两种 API 时使用共同的创建时间；同一种 API 的读取前后比较仍保留完整时间检查。这个差异已由 [CPython 官方问题记录](https://github.com/python/cpython/issues/157671) 说明。Windows 竞争变更检测不等于阻止拥有相同权限的恶意进程。请在受控、稳定的项目副本中运行，不把它当作操作系统沙箱。

输出文件使用独占创建，拒绝覆盖已有路径。若命令被强制终止，可能留下未完成的 ZIP；接收方必须验证。不要把输出 ZIP 或包含敏感路径的扫描报告推送到公开仓库。

## 与项目交付的关系

本工具的归档可作为任务输入凭据：项目标识、允许文件、用途、目标提供方和摘要明确可核对。对应的交付流程应另外记录代码提交、自动化测试证据、评审链接、测试或预发布环境、回退方案和批准人身份。

本工具不实现生产发布、交付批准或自动写入设备。生产环境需要独立的身份认证、职责分离和发布流程。归档中出现 `approved: true` 不构成审批，严格格式也会拒绝此类额外字段。

## 运行回归

```powershell
py -3 -m unittest discover -s tools/project_guard -p "test_*.py" -v
```

测试全部使用临时目录和合成内容，涵盖清单边界、密钥与个人信息候选、文件链接、稳定读取、归档重扫、篡改、路径穿越、容量限制和命令行返回码。Windows 重解析点属性有单元覆盖；真实 Windows 文件系统行为仍需在 Windows 上验收。
