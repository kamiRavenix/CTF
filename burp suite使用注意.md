# Burp Suite 使用笔记（踩坑与进阶）

> 这份笔记记录 Burp Suite 使用中的常见坑、避坑方法，以及高级操作。
> 重点包含你实战中踩过的「Content-Type 导致 POST 传参失效」问题，并扩展其他常见坑 + 进阶技巧。

---

## 目录

- [一、实战踩坑：Content-Type 导致 POST 传参失效](#一实战踩坑content-type-导致-post-传参失效)
- [二、Burp 常见坑速查](#二burp-常见坑速查)
- [三、POST 传参速查（内容 ↔ Content-Type 对照）](#三post-传参速查内容--content-type-对照)
- [四、POST 不出结果时的排查顺序](#四post-不出结果时的排查顺序)
- [五、Burp 常用功能导航](#五burp-常用功能导航)
- [六、Burp 高级操作](#六burp-高级操作)
- [七、安全声明](#七安全声明)

---

## 一、实战踩坑：Content-Type 导致 POST 传参失效

### 1.1 问题现象

用 Burp Repeater 手动构造 POST 请求，body 明明写了参数，服务器却**像没收到一样**（`$_POST` 取不到值、返回默认值）。

### 1.2 根本原因

**Burp Repeater 默认不会自动加 `Content-Type` 头**，而 PHP 等后端**只有当请求头带 `Content-Type` 时才解析 body**：

| 是否带 `Content-Type: application/x-www-form-urlencoded` | PHP 是否解析 body | 结果 |
|------------------------------------------------------|------------------|------|
| 有 | ✅ 解析成 `$_POST` 数组 | 正常 |
| 无 | ❌ `$_POST['ctf']` 为 null | **传参失效** |

### 1.3 实战案例（DASCTF 题）

题目要 `POST ctf[]=1`（传数组触发字符串拼接报错 → 出 flag）：

```http
POST / HTTP/1.1
Host: aa3120b47b313f275d3c8228.http-ctf2.dasctf.com
Content-Type: application/x-www-form-urlencoded        ← 关键！手动加
Content-Length: 9

ctf[]=1
```

- ❌ 不带 `Content-Type` → `Try harder!`（不出 flag）
- ✅ 带 `application/x-www-form-urlencoded` → **出 flag：`CTF2{742f37aa-71ec-4b76-baea-694d9385ae92}`**

### 1.4 避坑方法

1. **优先「抓包 → Send to Repeater → 改参数」**，让 Burp 带着服务器认可的完整请求头（含正确 Content-Type、Cookie）。
2. 手动拼请求时，**只要 body 有参数，就要检查/补上 `Content-Type`**。
3. 记住「内容 ↔ Content-Type」对照表（见第三节）。

---

## 二、Burp 常见坑速查

| 坑 | 现象 | 原因 | 解决 |
|----|------|------|------|
| **缺 Content-Type** | POST 参数失效，`$_POST` 取不到 | Repeater 默认不加 | 手动加 `application/x-www-form-urlencoded` |
| **Content-Length 不匹配** | 服务器读不到完整 body / 卡住 | body 变了但长度没更新 | 重发一次（Burp 一般自动算），或手动核对 |
| **body 多余字符** | 参数名被污染（如 `ctf[]=1;`） | 末尾多分号/空格/换行 | 确保 body 干净，无冗余字符 |
| **多余空行** | 请求格式错误，响应异常 | body 前多空行 | 空行只能有一个（头/体分隔） |
| **Cookie / 会话丢失** | 需登录的接口报 401/403 | 没带会话 Cookie | 抓包带 Cookie，或用 Session 功能 |
| **请求被代理拦截** | 无响应 / 超时 | Burp 没设代理或证书问题 | 配置代理 + 安装 Burp 证书 |
| **参数没编码** | 特殊字符（`{}`、`[`、`&`、`+`）传错 | 需 URL 编码 | 用 URL 编码或 Burp 的编码工具 |
| **GET/POST 混用** | 参数取不到 | 后端只认某种方法 | 确认方法，必要时改 `/` 和 body |
| **响应被压缩/乱码** | 看到乱码 | 没解压 gzip | 开启 Inspect 或 Decoder 解码 |
| **Intruder/爆破无结果** | 攻击无效 | 需带随机 token、速率、线程 | 配合宏、设置线程/延迟 |

---

## 三、POST 传参速查（内容 ↔ Content-Type 对照）

| 你要发送的内容 | Content-Type | body 示例 |
|---------------|-------------|-----------|
| 普通表单 `a=1&b=2` | `application/x-www-form-urlencoded` | `a=1&b=2` |
| 数组 `ctf[]=1&ctf[]=2` | `application/x-www-form-urlencoded` | `ctf[]=1&ctf[]=2` |
| JSON | `application/json` | `{"a":1,"b":2}` |
| 上传文件 | `multipart/form-data`（需要 boundary） | 见下方 |
| 纯文本 | `text/plain` | `hello` |

**multipart 上传文件的正确 body 格式：**
```
--boundary123
Content-Disposition: form-data; name="file"; filename="a.txt"
Content-Type: text/plain

文件内容
--boundary123--
```

> ⚠️ 注意：multipart 需要严格的 boundary 结构。**用裸的 `key=value` 配合 multipart 会解析失败**（这正是另一道题里 `ctf[]=1` 用 multipart 不出 flag 的原因）。普通传参请用 urlencoded。

---

## 四、POST 不出结果时的排查顺序

1. 检查 **Content-Type** 是否正确（最常见）。
2. 检查 **Content-Length** 是否和 body 长度匹配。
3. 检查 body 是否有**多余字符**（空格、换行、分号）。
4. 检查 **参数名** 是否对（如 `ctf[]` 的方括号）。
5. 检查是否缺 **Cookie / 认证头**。
6. 检查 **请求方法**（GET/POST）和 **URL 路径**。
7. 用 **Burp 的 Inspect / 原始响应** 看后端到底收到了什么。

---

## 五、Burp 常用功能导航

| 模块 | 作用 |
|------|------|
| **Proxy** | 抓包/改包，浏览器与目标间代理 |
| **Repeater** | 反复修改/重发单个请求（手工测试主力） |
| **Intruder** | 爆破/自动化（遍历参数、字典攻击） |
| **Decoder** | 编码/解码（Base64、URL、Hex 等） |
| **Comparer** | 对比两个请求/响应的差异 |
| **Sequencer** | 分析 token 随机性 |
| **Scanner** | 主动/被动扫描漏洞（Community 版功能有限） |
| **Target > Site map** | 站点地图，整理访问过的所有请求 |

---

## 六、Burp 高级操作

### 6.1 Proxy 高级：Filter（过滤器）
在 Proxy → HTTP History 里用 **Filter** 只显示想要的请求（如只看 POST、只看某个域名、只看 200/302/404 状态），快速定位目标请求。

### 6.2 Repeater：Ctrl+R 快捷发送
- 选中的请求 Send to Repeater 后可反复改。支持 **多次发送**、**调整 HTTP 版本**（1.0/1.1/2）。
- 用 **Inspector** 面板直接改 Header、Body，不必手动敲。

### 6.3 Intruder：爆破（Position + Payloads）
1. **Positions**：用 `§` 标记要爆破的位置（如 `username=§admin§`）。
2. **Payloads**：导入字典 / 简单数字 / 自定义。
3. 选择 Attack type（Sniper / Battering ram / Pitchfork / Cluster bomb）。
4. 注意：**需要登录、token、速率限制**的接口，配合 **Macros**（宏）自动拿 token、设置线程/延迟。

### 6.4 Macros（宏）：自动化会话
在 **Settings → Sessions → Macros** 定义宏，用于自动登录、自动拿 csrf token 等重复动作，配合 Intruder/主动扫描，解决需要认证的爆破。

### 6.5 Extensions（扩展插件）
- **安装**：Settings → Extensions → BApp Store。
- **推荐**：
  - `Logger++`：记录所有请求/响应。
  - `Request Smuggler`：HTTP 请求走私测试。
  - `Autorize`：越权测试。
  - `Active Scan++`、`403 Bypasser` 等。

### 6.6 Decoder + Comparer 组合
- **Decoder**：对响应/参数做 Base64、URL、Hex、ASCII、HTML 等多种编码转换，调试加密/编码参数。
- **Comparer**：对比两个响应差异（如爆破时区分正确密码与错误密码的响应差异）。

### 6.7 Repeater 修改 HTTP 协议技巧
- 需要**请求走私** / 自定义头部顺序时，用 Raw 编辑。
- 可以用 `\r\n` 精确控制换行，构造畸形请求测试。

### 6.8 配合浏览器：手动操作 + 抓包
- 开启 **Intercept**（拦截）逐个改包，或关闭拦截让流量直接过，只在需要时手动改。
- 用 **Target → Site map** 追踪整站结构，发现隐藏接口。

### 6.9 放行/拦截规则（Scope）
在 **Proxy → Options → Match and Replace** 设置自动替换（如替换 UA、token）。在 **Scope** 里限定只关注目标域名，避免误拦无关流量。

### 6.10 被动扫描
社区版也支持被动扫描：浏览页面时自动记录，对可疑点标记，配合手动深入。

---

## 七、安全声明

> ⚠️ Burp Suite 是安全测试工具，所有操作**仅限在授权的目标（CTF 靶场、自建环境、明确授权的测试）上使用**。未经授权对真实站点测试属违法行为。
>
> 初学者建议先在 DVWA、Vulhub、Pikachu 等本地靶场练习 Burp 操作。
