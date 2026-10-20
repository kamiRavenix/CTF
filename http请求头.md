# HTTP 请求头笔记

> 一句话总纲：请求头几乎全部由客户端书写，服务端无法验证。凡是拿请求头做安全判断的逻辑，先天可绕。

---

## 一、请求报文长什么样

```
GET /Secret.php HTTP/1.1          <- 请求行：方法 路径 协议版本
Host: example.com:9999            <- 头字段，一行一个
User-Agent: Mozilla/5.0
Referer: https://example.com/
                                   <- 空行：头部结束的标志
body                              <- 请求体，GET 通常为空
```

要点：

- 路径只写 `/Secret.php`，不写域名端口，域名在 `Host` 里。
- `Host` 在 HTTP/1.1 中是**必需**的，服务端靠它选虚拟主机。
- 头字段名不区分大小写，值区分。
- 空行是分界线，少一个空行服务端会把 body 当成头来解析。

---

## 二、分类速查表

| 类别 | 头字段 | 作用 | 攻击面 |
|---|---|---|---|
| 路由定位 | `Host` | 选虚拟主机 | Host 头注入、缓存投毒、密码重置链接投毒 |
| 身份会话 | `Cookie` | 会话票据 | 越权、IDOR、会话固定、SQL 注入点 |
| 身份会话 | `Authorization` | Basic / Bearer | 直接换身份做水平越权 |
| 身份会话 | `X-Forwarded-For`、`X-Real-IP`、`Client-IP`、`Forwarded` | 声明来源 IP | IP 白名单绕过 |
| 身份会话 | `Referer` | 来源页 | 来源校验绕过、CSRF 防护绕过 |
| 身份会话 | `Origin` | 跨源来源 | CORS 误配利用 |
| 客户端指纹 | `User-Agent` | 客户端标识 | 客户端白名单绕过 |
| 客户端指纹 | `Sec-Ch-Ua*` | 新版客户端提示 | 反爬指纹 |
| 内容协商 | `Accept`、`Accept-Language`、`Accept-Encoding` | 声明的偏好 | 一般无 |
| 内容解析 | `Content-Type` | body 解析方式 | 上传绕过、参数污染、反序列化 |
| 内容解析 | `Content-Length`、`Transfer-Encoding` | body 长度/分块 | 请求走私 CL.TE / TE.CL |
| 代理框架 | `X-Original-URL`、`X-Rewrite-URL` | 路径改写 | 鉴权绕过 |
| 代理框架 | `X-Forwarded-Host`、`X-Forwarded-Proto` | 原始主机/协议 | SSRF 与重定向劫持 |
| 安全策略 | `Sec-Fetch-Site/Mode/Dest/User` | 请求来路声明 | CSRF 防护依据 |
| 安全策略 | `X-CSRF-Token` | 防跨站 | 配合 Cookie 场景 |

---

## 三、逐类详解

### 1. 路由：`Host`

服务端据此决定「你访问的是哪个站点」。共享 IP 的靶场里，`Host` 与 TLS 的 SNI 一起决定流量去哪台容器，所以**必须带端口**：`host:9999`。

攻击场景：密码重置流程用 `Host` 拼出重置链接，攻击者把 `Host` 改成自己的域名，受害者点邮件里的链接就把 token 送到攻击者服务器。

### 2. 身份与会话

`Cookie` 是主战场。测试时关注：是否可预测、是否缺少 `HttpOnly`/`Secure`、改一个字符能不能变成别人。

`Authorization: Basic base64(user:pass)` 可直接解码替换。

IP 白名单类头有四个常见名字，实现里只认其中一个，四个都要试：

```
X-Forwarded-For: 127.0.0.1
X-Real-IP: 127.0.0.1
Client-IP: 127.0.0.1
Forwarded: for=127.0.0.1
```

`X-Forwarded-For` 本身是可追加的链：`真实IP, 代理1, 代理2`，很多框架取第一个值，所以直接写 `127.0.0.1` 即可。

### 3. 客户端指纹

`User-Agent` 常被用作「只允许某客户端/某浏览器」的实现，一行字符串改掉就过。

`Sec-Ch-Ua`、`Sec-Ch-Ua-Mobile`、`Sec-Ch-Ua-Platform` 是 Chromium 的新式客户端提示，其中 `"Not A(Brand";v="99"` 是 GREASE 值，用来防止服务端写死解析。

### 4. 内容解析

`Content-Type` 决定服务端如何解析 body。`multipart/form-data`、`application/json`、`application/x-www-form-urlencoded` 三种切换常常能触发不同的代码分支，是上传绕过和参数污染的第一步。

`Content-Length` 与 `Transfer-Encoding` 同时出现且语义冲突时，前置代理与后端服务器可能理解不一致，把多余部分当成下一个请求——这就是请求走私。

### 5. 代理与框架扩展

很多 WAF 只看原始路径，而后端框架会优先读改写头：

```
GET / HTTP/1.1
X-Original-URL: /admin
```

WAF 认为你在访问 `/`，后端认为你在访问 `/admin`。同类还有 `X-Rewrite-URL`、`X-Forwarded-Prefix`。

### 6. 安全策略

`Sec-Fetch-*` 由浏览器自动生成，取值为 `none` / `same-origin` / `same-site` / `cross-site`。`Sec-Fetch-Site: cross-site` + `Mode: navigate` 就会被严格的 CSRF 防护拦下。但这些头由浏览器生成，脚本化客户端可以随意伪造。

---

## 四、实战优先级 TOP 5

遇到「校验不通过」时，按这个顺序试：

1. `X-Forwarded-For: 127.0.0.1` —— 绕过「仅内网/仅本机」
2. `Referer: <目标站点自己的域名>` —— 绕过来源校验
3. `User-Agent: <被点名的客户端>` —— 绕过客户端白名单
4. `Cookie` —— 换身份、改权限
5. `Host` —— 改路由、投毒

---

## 五、案例：SycSecret 四层头校验

题目地址特征：`https://<id>.tcp-ctf2.dasctf.com:9999/`，Apache 2.2.15 + PHP 5.3.3，自签证书需 `-k`。

首页源码里藏入口，`onclick="return false"` 让鼠标点不动，但 `href` 是明文：

```html
<a onclick="return false" href="Secret.php">氛围</a>
```

逐层解锁，每层只提示下一个条件：

| 请求 | 响应 |
|---|---|
| `GET /Secret.php` | `It doesn't come from 'https://Sycsecret.buuoj.cn'` |
| `+ Referer: https://Sycsecret.buuoj.cn` | `Please use "Syclover" browser` |
| `+ User-Agent: Syclover` | `No!!! you can only read this locally!!!` |
| `+ X-Forwarded-For: 127.0.0.1` | `CTF2{...}` |

一把梭（Windows PowerShell）：

```powershell
curl.exe -k "https://<你的实例>.tcp-ctf2.dasctf.com:9999/Secret.php" -H "Referer: https://Sycsecret.buuoj.cn" -A "Syclover" -H "X-Forwarded-For: 127.0.0.1"
```

Linux 版去掉 `.exe` 即可，两者参数完全一致。

---

## 六、工具操作

### curl

```bash
curl -k -i <url>                              # -k 忽略证书，-i 显示响应头
curl -e "https://a.com/" <url>                # -e 是 Referer 简写
curl -A "Syclover" <url>                      # -A 是 User-Agent 简写
curl -H "X-Forwarded-For: 127.0.0.1" <url>    # 其余头用 -H
curl -X POST -d "a=1" <url>                   # 发 POST body
curl -o out.html <url>                        # 存文件
```

### Burp

1. 浏览器设代理 → 访问目标 → Proxy 历史里找到目标请求
2. 右键 **Send to Repeater**
3. 在 Raw 视图里直接改/加头，点 Send
4. 对比每次响应的变化，定位是哪一项在控制流程

---

## 七、环境与坑

- **Windows PowerShell 里必须写 `curl.exe`**。`curl` 是 `Invoke-WebRequest` 的内置别名，参数体系完全不同（`-Uri`/`-OutFile`/`-Headers`）。cmd.exe 里没有这个别名，可以直接 `curl`。
- PowerShell 多行命令的续行符是反引号 `` ` ``，**反引号后不能有空格**，否则命令断掉。新手杀手，能写单行就写单行。
- Windows 版 curl 链接 Schannel，Linux 版链接 OpenSSL。`-k` 行为一致，但 `--ciphers` 语法不同，`--cert-type`、`--capath` 在 Windows 上不可用。
- 浏览器 JS 无法设置 `Referer`、`Host`、`Cookie`、`Origin` 等禁止修改的头（forbidden header names），Burp 和 curl 不受此限制。

---

## 八、一条根本认知

前端的一切隐藏与拦截——`onclick="return false"`、`display:none`、JS 校验——都不是访问控制，只是 UI 行为。

真正的访问控制在服务端。而服务端如果拿客户端自报的字段（UA、Referer、XFF）当凭证，等价于把门锁装在了门的内侧。
