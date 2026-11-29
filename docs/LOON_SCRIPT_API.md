# Loon / Shadowrocket 脚本 API 兼容清单（P1）

> 本清单对应内核 `core/src/script.rs`（QuickJS，2026-11）。未列出的宿主 API 视为**未支持**：
> 脚本仍会被编译，但用到未支持能力时会报错/跳过，并在模块页面把该脚本标成「部分可用」或「不可用」。

## 宿主对象

| API | 状态 | 说明 |
| --- | --- | --- |
| `$request` | 支持 | `url/method/headers/body`；`$request.headers` 可直接读写 |
| `$response` | 支持 | `status/headers/body`；响应阶段脚本可改写 |
| `$done(obj)` | 支持 | 只认第一次调用；重复调用被忽略 |
| `$persistentStore` | 支持 | 进程内持久化，上限 1 MiB / 256 键；不是系统级持久化 |
| `$httpClient` | 支持 | `get/post/put/delete`，仅 http/https，默认拒绝私网/环回；单次 1 MiB，最多 32 次 |
| `$notification` | 支持 | 站内通知队列，最多 32 条 |
| `$argument` | 支持 | 按模块 `[Argument]` 默认值 + 用户覆盖 + 类型转换 |
| `$environment` | 支持 | 只读：`app/version/device/locale` 等基础字段 |
| `$utils` | 支持 | `getByteLength/base64Encode/base64Decode/md5/sha256` |
| `$script` | 支持 | 当前脚本名/开始时间等元信息 |
| `console` | 支持 | `log/warn/error`，最多 64 条回传 |

## 语言与异步

- `Promise` / `async/await`：支持（执行器会驱动微任务队列）。
- `setTimeout(fn, ms)`：支持，单次执行；`setInterval` 语义同 Loon，仅执行一次，避免无限循环。
- 超时：默认 5 s，上限 10 s；死循环由 QuickJS 中断回调终止。
- 内存：单次执行 32 MiB，栈 512 KiB；超出直接失败并回退。

## `require` 白名单

只暴露纯函数模块，不开放文件系统/网络/进程能力：

- `crypto`：`md5/sha1/sha256/hmacSha256`
- `base64`：`encode/decode`
- `util`：`getByteLength/base64Encode/base64Decode/md5/sha256`

其它模块名直接报错 `require: 不支持的内置模块 <name>`。

## 明确未提供

| 能力 | 表现 |
| --- | --- |
| `fetch()` | 未注入；调用会抛 `undefined is not a function`，脚本条目标「部分可用」 |
| `XMLHttpRequest` | 同上 |
| `WebAssembly` | 未启用，`WebAssembly` 为 `undefined` |
| `eval` / `Function` 构造器 | 主动删除，禁止动态求值（安全边界） |
| 文件 / 进程 / 原生扩展 | `require` 白名单之外一律拒绝 |

## 失败与可见性

1. 脚本语法错误、阶段非法、URL 正则非法、正文为空或超过 4 MiB：该脚本不进入执行表；
   `unsupported` 列表带脚本名，模块页对应条目显示原因。
2. 执行期异常/超时/超内存：本次请求按「未改写」回退，隧道不受影响；日志写入 `script` 分类。
3. 模块页脚本行显示：可用 / 部分可用（列出缺失 API）/ 不可用（正文缺失）/ 已禁用。
