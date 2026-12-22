# wizpacket

统一 Python GUI 网络封包工具箱（PySide6），把 `crack-tool-py` 里分散的 7 个「网络封包/HTTP 分析」工具汇总为**单一 GUI**，三个功能面板。

## 目录

```
wizpacket/
  main.py            唯一 GUI 入口 (python -m wizpacket) + 无界面 selftest
  __init__.py        版本与文档
  __main__.py        python -m wizpacket 入口
  capture.py         抓包内核 (无 Qt 依赖): IP 解析 / TCP 流重组 / HTTP 解压 /
                    帧分层解码 / 过滤器 / .sfd 存取 / 连接表枚举 / 方向判定
  proxy.py           HTTP 内核 (无 Qt 依赖): 报文解析 / 会话结构化分析 /
                    聚合统计 / 上游转发 / 重发
  test_wizpacket.py  自检 (纯逻辑 + GUI 离屏构建)
```

## 功能域（对应 crack-tool-py 工具）

| 面板 | 功能 | 对应原工具 |
|------|------|-----------|
| **Sniffer 嗅探** | 适配器选择 + 启停/清除, raw socket (SIO_RCVALL) 混杂抓包; IPv4/TCP/UDP/ICMP 解析; UDP/ICMP 逐包成行 + TCP 双向流重组; HTTP 自动识别与 gzip/deflate 解压; 方向(出站/入站)与 Winsock 函数(send/recv)分色; MaxPackets 上限; 协议 + NPL 风格显示过滤器; 帧详情分层协议树 + Hex/Text 双视图; 协议分布统计; TCP 连接表枚举 (状态/进程 PID); .sfd 与文本存取 | MiniSniffer · SmartSniff(Smsniff_x64) · WSockExpert · Microsoft Network Monitor 3.4 |
| **HTTP 请求** | 方法/URL/头/体/HTTP 版本 → http.client 发送 → 完整**原始请求/响应报文**视图 + 语法高亮; 自定义代理; 超时; 重定向跟随 | HttpSpy |
| **调试代理** | 本地 MITM 抓取代理 (默认 127.0.0.1:8080, CONNECT 隧道); 会话结构化分析 (头/查询/表单/Cookie 表, 耗时/大小); 按 状态码/Content-Type/方法/域名 聚合统计; 多维过滤 (方法/状态码/域名/类型/关键字); 选中会话查看原始报文; Resubmit 重发; 导出 txt / json | HTTP Debugger Professional 9.11 · IEInspector HTTP Analyzer 7.6.4 |

## 设计

- **纯逻辑与 GUI 分离**：`capture/proxy` 两模块无 Qt 依赖，可单独导入测试；`main.py` 用 PySide6 拼装三个 `QTabWidget` 面板。
- **统一抓包引擎**：一次 SIO_RCVALL 接收同时喂给「逐包成行 (UDP/ICMP)」「TCP 流重组 (SmartSniff)」「帧分层解码 (NetMon)」三条管线，停止时冲刷重组器残留数据。
- **方向判定**：以本机 IPv4 地址表判定出站/入站（替代原版的源端口启发式，旁观流量标 `-`）。
- 抓包需**管理员权限**（SIO_RCVALL）；代理面板在普通权限下即可使用。

## 安装依赖

```bash
pip install PySide6
```

纯逻辑模块（capture/proxy）无需任何第三方依赖。

## 用法

```bash
# 无界面自检 (纯逻辑 + 离屏 GUI 构建)
python -m wizpacket --selftest

# GUI (默认)
python -m wizpacket
```

使用：
- **Sniffer**：Start Capture 后实时查看；需管理员权限；可用 NPL 过滤器 (`tcp` / `http` / `dns` / `ip.addr==1.2.3.4`)。
- **HTTP 请求**：填 URL/方法/头/体 → Send，查看原始报文。
- **调试代理**：Start Proxy 后把浏览器/应用代理设为 `127.0.0.1:8080`，会话自动入表。

## 自检

```bash
python wizpacket/test_wizpacket.py            # 纯逻辑 + GUI 离屏构建
python wizpacket/test_wizpacket.py --logic    # 仅纯逻辑 (无需 Qt)
```
