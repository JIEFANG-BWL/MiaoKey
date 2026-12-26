# 秒钥 MiaoKey

一个离线生成两步验证码的浏览器扩展，支持桌面版 **Microsoft Edge** 和 **Google Chrome**。输入主密码后，关闭弹窗仍保持解锁，连续 **30 分钟** 未操作秒钥才会自动锁定。点击数字或「复制」会把不含空格的验证码写入剪贴板。

[下载安装包](https://github.com/JIEFANG-BWL/MiaoKey/releases/latest) · [安装步骤](#安装) · [备份与迁移](#备份与迁移) · [隐私与安全](#隐私与安全)

<p>
  <img src="docs/home.png" width="320" alt="秒钥主界面，列出三个演示账户、验证码和倒计时">
  &nbsp;
  <img src="docs/add.png" width="320" alt="通过二维码、配置链接或 Base32 密钥添加账户">
</p>

截图和测试只使用演示账户与公开测试密钥。请勿用这些密钥保护自己的账户。

## 安装

1. 在 [Releases](https://github.com/JIEFANG-BWL/MiaoKey/releases/latest) 下载 `MiaoKey-版本号.zip`。解压到准备长期保留的目录，确认目录内有 `manifest.json`。直接使用仓库源码时，选择其中的 `extension` 目录即可，无需构建。
2. 在地址栏打开对应的扩展管理页，启用「开发人员模式」或「开发者模式」。
3. 点击「加载解压缩的扩展」或「加载已解压的扩展程序」，选择第 1 步中包含 `manifest.json` 的文件夹。在浏览器工具栏固定秒钥。

| 浏览器 | 扩展管理页 | 官方操作说明 |
| --- | --- | --- |
| Microsoft Edge | `edge://extensions/` | [旁加载扩展](https://learn.microsoft.com/zh-cn/microsoft-edge/extensions-chromium/getting-started/extension-sideloading) |
| Google Chrome | `chrome://extensions/` | [加载已解压的扩展](https://developer.chrome.com/docs/extensions/get-started/tutorial/hello-world#load-unpacked) |

此版本通过 GitHub 分发，需手动更新。更新前先导出备份。将新版文件放入原目录，再从扩展管理页重新加载。**请勿先卸载**，卸载会清除扩展的[本机数据](https://developer.chrome.com/docs/extensions/reference/api/storage#property-local)。

### 在普通标签页打开

右键单击工具栏的秒钥图标，选择「扩展选项」或「选项」，即可[在标签页打开](https://developer.chrome.com/docs/extensions/develop/ui/options-page)同一个密钥库。该入口无需打开工具栏弹窗。用完后可直接关闭标签页，或先点击锁图标结束解锁会话。

如果 Windows 的 Alt+Tab 在弹窗关闭后仍显示空白标题，可先改用上述入口。Windows 也可能把来自应用的标签页列入 Alt+Tab，详见[微软的多任务处理说明](https://support.microsoft.com/en-us/windows/experience/how-to-multitask-in-windows)。秒钥不会调整系统的切换器设置。

## 绑定一个网站

1. 第一次打开秒钥时，设置一个独立的长主密码，至少 10 个字符。请妥善保管，秒钥无法代为找回。
2. 在网站的账户安全设置中开启两步验证，选择「身份验证器应用」。先截取单个二维码，或复制网站提供的设置密钥，再打开秒钥，避免切换页面时弹窗关闭。
3. 点击「添加」。可直接粘贴截图，选择 PNG 或 JPEG 图片，或输入 Base32 密钥或 `otpauth://totp/` 配置链接。图片最大 8 MiB，最长边 4096 像素，总计不超过 1200 万像素。
4. 核对服务名、账号和参数，点击「保存账户」。手动录入时，服务名和账号至少填一项。点击验证码，将其填回网站完成绑定，并单独保存网站提供的恢复码。
5. 建议在保留已登录会话的情况下验证一次新登录，然后导出加密备份。

秒钥支持 [RFC 6238 TOTP](https://www.rfc-editor.org/rfc/rfc6238) 和常见的 [otpauth 配置格式](https://github.com/google/google-authenticator/wiki/Key-Uri-Format)。默认使用 SHA-1、6 位、30 秒，可选 SHA-256 或 SHA-512、8 位和 5 至 300 秒的整数周期。密钥至少需要 16 个 Base32 字符。暂不支持 HOTP、短信、推送确认或批量迁移二维码。

### 网站提示验证码不正确

以 [GitHub.com 首次绑定](https://docs.github.com/zh/authentication/securing-your-account-with-two-factor-authentication-2fa/configuring-two-factor-authentication) 为例，使用当前绑定页面的二维码或设置密钥（Setup key）。标准参数为 **SHA-1、6 位、30 秒**。

验证码列表右侧的「算法自检通过」表示当前浏览器已通过公开样例测试，不代表密钥、设备时间或网站绑定已通过验证。若自检失败，秒钥会暂停显示和复制验证码，仍可编辑和导出备份。设置与备份页会显示此浏览器使用的本机时间。

1. 在秒钥打开「添加」，粘贴这次绑定的二维码截图或设置密钥。若密钥框里已有草稿，需要替换时先全选。服务名填 GitHub 后，如果参数不符，可点击「使用 GitHub 默认参数」。
2. 如果密钥和参数匹配本地账户，点「查看已有验证码」定位到有绿色边框的卡片。也可以在原账户的「编辑」中粘贴设置密钥核对，仅核对时直接返回。所有比较都在本机完成，无法确认网站是否已经接受绑定。
3. 如果提示同名账户的密钥不同，先核对 GitHub 用户名与当前绑定页。需要保留原条目时通过「添加」另存，给新条目起容易区分的名字。核对成功前请勿删除原账户。
4. 等新一轮验证码出现，点击「复制」，及时粘贴到清空的验证框，保留开头的零。仍被拒绝时，请核对设备时间，参阅 [GitHub 故障排除指南](https://docs.github.com/zh/authentication/securing-your-account-with-two-factor-authentication-2fa/troubleshooting-two-factor-authentication)。如遇尝试限制，请暂停重试。

## 解锁与锁定

- 首次创建、输入正确的主密码、恢复密钥库或更改主密码后，开始 30 分钟的解锁会话。在同一浏览器配置中关闭再打开弹窗，可以继续查看验证码。
- 在秒钥内点击、打字、粘贴或滚动滚轮，会从本次操作起重新计时 30 分钟。仅打开弹窗查看、验证码刷新和在其他网页活动均不续期。没有提交的登录密码仍会在闲置 2 分钟后清空。
- 需要立即退出时，点击右上角的锁。完全退出浏览器、重新加载或更新扩展也会结束会话。**离开设备前请手动锁定**，解锁期间能操作该浏览器的人也能查看验证码。

### 继续上次的操作

在一次解锁期间，关闭再打开秒钥会回到上次使用的页面。比如在「添加账户」里输入了服务名和部分密钥，切回网站复制其余信息，再打开秒钥就能接着填。工具栏弹窗和普通标签页共用一份最近的草稿。

- 保留搜索词、滚动位置、输入光标和选区、未提交的账户信息、设置密钥或配置链接、算法、位数、周期和高级设置展开状态。恢复后密钥默认遮盖，动态验证码按当前时间重新计算。
- 保留设置、备份导入、修改密码和删除确认页面。恢复页面不会自动保存、导入或删除账户。主密码、新密码、确认密码、备份密码以及选择的文件不会保留，二维码只保留识别后填入表单的内容。
- 点击「保存账户」才会把账户写入密钥库。在添加或编辑页面点击返回会放弃这份草稿。锁定、会话过期、完全退出浏览器或重新加载扩展也会清除草稿。

## 备份与迁移

- **导出**　解锁后点击右上角「设置与备份」→「导出加密备份」。确认下载完成，将 JSON 文件单独保存在安全位置。添加、删除、修改账户或更换主密码后，重新备份。
- **迁移到新浏览器**　在首次使用页面选择「从加密备份恢复」，选择文件并输入导出时的主密码。恢复后仍使用该密码。两个浏览器的数据各自独立，后续改动不会自动同步。
- **合并到已有密钥库**　在「设置与备份」中选择「导入加密备份」。相同密钥、算法、位数和周期的账户会跳过，本地标签和主密码保持不变。
- **忘记密码**　修改主密码不会让旧备份失效。有旧备份和对应密码时，可在另一浏览器配置中恢复。否则需要使用各网站的恢复码或账户恢复流程重新绑定。

请不要将自己的 JSON 备份、二维码、配置链接、密钥或恢复码上传到公开仓库、Issue 或聊天中。

## 隐私与安全

- Manifest V3 仅申请 `storage` 和 `alarms`，分别用于保存密钥库与管理会话、安排超时清理。没有网页访问权限、内容脚本、统计上报或云同步。扩展页面的内容安全策略禁止网络连接。二维码通过本地 [jsQR](extension/vendor/NOTICE.md) 在独立 Worker 里读取。
- 主密码通过 Web Crypto 的 [PBKDF2-HMAC-SHA-256](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2) 派生密钥，使用 600,000 次迭代和随机 16 字节盐。账户信息及密钥整体使用 AES-256-GCM 加密，每次写入重新生成 [96 位 IV](https://developer.mozilla.org/en-US/docs/Web/API/AesGcmParams) 并附 128 位验证标签。本地和备份只保存版本、加密参数和密文。主密码不写入扩展存储。
- 解锁期间，派生的 AES 密钥和最近操作时间暂存在浏览器的 [`storage.session` 内存区域](https://developer.chrome.com/docs/extensions/reference/api/storage#property-session)，仅供受信任的扩展上下文访问。后台服务工作线程通过 [`alarms`](https://developer.chrome.com/docs/extensions/reference/api/alarms) 清理过期会话。系统休眠可能延迟清理，弹窗每次恢复前都会独立检查有效期。
- 草稿经 AES-GCM 加密后保留在上述内存区域，绑定本次登录和当前密钥库版本，不写入持久存储或导出的备份。保存和恢复草稿本身不会延长解锁时间。
- 复制的验证码可能保留在系统剪贴板历史中。绑定二维码、原始截图和剪贴板中的密钥也需要自行妥善处理。
- 本项目尚未经过独立安全审计。设备被控制、扩展目录被修改或主密码泄露都可能使本地保护失效。将登录密码和验证码保存在同一设备会增加设备失陷时的风险。[一次性验证码不能抵御钓鱼](https://pages.nist.gov/800-63-4/sp800-63b.html)。高价值账户建议优先使用网站支持的通行密钥或硬件安全密钥，并保留独立的恢复方式。

## 开发与验证

扩展直接加载 `extension/` 中的静态文件。只需 Node.js 22+ 即可运行单元测试。发布包使用 Python 3.9+ 标准库生成，包含固定文件清单和 SHA-256 校验文件，输出至 `dist/`。

```sh
npm test
python scripts/package.py
```

单元测试覆盖 RFC 6238 附录 B 的 18 个标准样例、配置解析、时间边界、二维码解码、备份格式、密码错误、篡改检测、会话续期与过期处理。

可以用 jsdom 验证输入、关闭、重开和锁定流程，以及手动绑定、恢复草稿后重复粘贴、核对本地账户和复制时恰好过期等情形。测试直接使用扩展的页面和脚本，采用模拟剪贴板，无需启动浏览器。

```sh
npm install --no-save --ignore-scripts --no-package-lock jsdom@26.1.0
node scripts/popup-test.mjs
```

可选的端到端测试会启动本机安装的 Chrome 和 Edge。测试使用独立的临时配置和模拟剪贴板，通过 Playwright 的私有调试管道加载本地扩展。可传入解压后的扩展绝对路径作为脚本参数。

```sh
npm install --no-save --ignore-scripts --no-package-lock playwright-core@1.65.1
node scripts/browser-test.mjs
```

在 Windows 上可用下列命令计算发布包的 SHA-256，与同一版本的 `.sha256` 文件比对。

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\MiaoKey-1.2.1.zip
```
