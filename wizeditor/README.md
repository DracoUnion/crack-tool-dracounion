# wizeditor

统一 Python GUI 编辑器工具箱（PySide6），把 `crack-tool-py` 里分散的「编辑器」工具汇总为**单一 GUI**，一套共享文件缓冲区（打开一次，四个面板各自呈现/编辑）。

## 目录

```
wizeditor/
  main.py            唯一 GUI 入口 (python -m wizeditor) + 无界面 selftest
  __init__.py        版本与文档
  __main__.py        python -m wizeditor 入口
  hexcore.py         十六进制引擎 (转储/搜索/熵/填充/解析, 无 GUI 依赖)
  template.py        010 .bt 二进制模板引擎 + Data Inspector
  textcore.py        文本编码/Hex 视图/偏好文件/.uep/高亮规则
  pe.py              PE 资源目录解析 (32/64 位)
  rc.py              资源反编译 / 图标组提取
  test_wizeditor.py  自检 (纯逻辑 + GUI 离屏构建)
```

## 功能域（对应 crack-tool-py 工具）

| 面板 | 功能 | 对应原工具 |
|------|------|-----------|
| **Hex 十六进制** | 打开/跳转/搜索/编辑字节/填充/复制 Hex/保存 + Data Inspector + 文件信息(大小/熵) | HexWorkshop 6.8 · WinHex 19.9 |
| **Template 模板** | 载入 .bt 模板 -> 解析二进制为字段树 (010 Binary Template 引擎) | 010 Editor 6.0 |
| **Text 文本** | 文本/Hex 双模式 / 语法高亮 / 查找替换 / 编码(utf-8/gbk/latin1) / 统计 / .uep 偏好 | UltraEdit · EverEdit |
| **Resources 资源** | PE 资源树 / 图标位图预览 / RC 反编译 / 导出 / 替换 | ResEdit · ResourceHacker · ResScope · ResHacker |

## 设计

- **纯逻辑与 GUI 分离**：`hexcore/template/textcore/pe/rc` 五个模块无 Qt 依赖，可单独导入测试；`main.py` 用 PySide6 拼装界面（四个 `QTabWidget` 面板共享同一 `self.data` 缓冲区）。
- **Data Inspector**：在偏移处按 u8/u16/u32/u64/i32/f32/f64 + ASCII 解释，随 Hex 面板 Goto 联动。
- **010 模板引擎**：解析 `typedef struct { ... }` 与基本类型/数组，按小端映射 struct 格式解析出字段值。
- **资源编辑**：解析 PE 资源目录三级树（类型→名称→语言），预览图标/位图，反编译 RC，导出/在内存替换。

## 安装依赖

```bash
pip install PySide6
```

纯逻辑模块（hexcore/template/textcore/pe/rc）无需任何第三方依赖。

## 用法

```bash
# 无界面自检 (纯逻辑, 任意环境)
python -m wizeditor --selftest

# GUI (默认)
python -m wizeditor

# GUI 并打开文件
python -m wizeditor some_file.exe
```

## 自检

```bash
python wizeditor/test_wizeditor.py            # 纯逻辑 + GUI 离屏构建
python wizeditor/test_wizeditor.py --logic    # 仅纯逻辑 (无需 Qt/显示)
```

离屏 GUI 自检使用 `QT_QPA_PLATFORM=offscreen`，在无显示环境下验证 PySide6 界面可构造并渲染各面板。
