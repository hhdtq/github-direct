# GitHub 直连助手

Windows 下给 GitHub 挑一条当前网络最快的线路并写进 hosts 的小工具。不装驱动、不改系统代理、不留后台进程，随时一键还原。

![界面预览](https://fastly.jsdelivr.net/gh/hhdtq/github-direct@main/%E7%95%8C%E9%9D%A2%E9%A2%84%E8%A7%88.png)

## 下载

最新版本：[Releases · v1.0.0](https://github.com/hhdtq/github-direct/releases/latest)（Windows 单文件 exe，约 11 MB，免安装）

## 它解决什么问题

国内访问 GitHub 常见三种症状：网页转圈、`git clone` 卡在 `Receiving objects`、下载 Archive/Release 断流。根因通常是 DNS 污染 + 部分域名被按域名阻断。

这个工具只做一件事：给每个 GitHub 域名实测出当前网络下最快的可用 IP，写进 hosts。

## 为什么不是"随便找个 IP 填进去"

选线标准是**真实的 TLS + HTTP 握手**，不是 TCP 端口通不通。

实测中会遇到这种情况：`raw.githubusercontent.com` 的候选 IP 端口全是通的（40ms），但 TLS 握手一律被重置——只看端口就会选到死线。所以每条候选线路都要完成一次完整握手并拿到 HTTP 响应，才算可用。

## 候选线路的三个来源

| 来源 | 作用 |
| --- | --- |
| 阿里 / 腾讯 / AdGuard 的 DoH 解析 | 拿到当前网络就近的 GitHub 前端 IP |
| GitHub 官方 `api.github.com/meta` 地址段 | 官方公布的地址，随时间自动更新，不会烂掉 |
| 社区长期使用的 IP 池 | 前两路都失效时的兜底 |

三路并发实测，按握手耗时排序取最快；没通过实测的域名不写，避免把原本能用的解析改坏。

## 功能

- **一键加速**：选线 → 写 hosts → 刷新 DNS → 逐域名验证，全过程约 10~30 秒
- **连通性自检**：13 个域名逐个验证，表格显示选定 IP、握手耗时、是否可访问
- **还原 hosts**：标记块整段删除，写入前自动备份原文件
- **链接转换**：raw 文件链接转 jsDelivr 加速地址（`raw.githubusercontent.com` 被按域名阻断时用）

## 覆盖的域名

```
github.com                      api.github.com
codeload.github.com             objects.githubusercontent.com
release-assets.githubusercontent.com
raw.githubusercontent.com       gist.github.com
gist.githubusercontent.com      avatars.githubusercontent.com
camo.githubusercontent.com      media.githubusercontent.com
user-images.githubusercontent.com
github.githubassets.com
```

## 已知限制

`raw.githubusercontent.com` 和 `gist.github.com` 在当前网络下是**按域名**阻断的：TCP 能连，TLS 一律被重置，换任何 IP 都无效，hosts 也解决不了。这不是程序的 bug。

需要打开 raw 文件链接时，用界面里的「链接转换」：把 `https://github.com/用户/仓库/blob/分支/路径` 或 `raw.githubusercontent.com` 的链接贴进去，一键转成 `fastly.jsdelivr.net/gh/...` 地址。

浏览仓库、搜索、Issues、克隆代码、下载 Release 附件都不受影响。

## 使用

1. 双击 `GitHub直连助手.exe`（或 Release 里的 `GitHubDirect.exe`），UAC 弹窗点「是」（写 hosts 必须管理员权限）
2. 点「一键加速」，等表格里所有域名出结果
3. 打开浏览器验证
4. 想恢复原样：点「还原 hosts」

首次运行 Windows 可能提示「已保护你的电脑」，点「更多信息 → 仍要运行」。新编译的 exe 第一次启动会被杀软扫描，可能需要等十几秒，之后秒开。

命令行自检（不开界面，输出选线明细）：

```
GitHubDirect.exe --selftest
```

## 数据位置

```
C:\ProgramData\GitHubDirect\
  hosts_backup_*.txt   每次写入前的 hosts 备份（保留最近 10 份）
  state.json           上次选中的最优 IP，下次优先复用
  run.log              运行日志
```

程序只会读写 `C:\Windows\System32\drivers\etc\hosts` 和上面这个目录，不联网上传任何数据，网络请求仅用于 DoH 解析和线路测速。

## 从源码构建

Python 3.12 + tkinter，单文件，无第三方依赖。

```bat
pip install pyinstaller
pyinstaller --onefile --windowed --name "GitHub直连助手" --icon app.ico ^
            --add-data "app.ico;." github_direct.py
```

## 许可

MIT