# diskscan

[English](README.md) | **简体中文**

一个无依赖、**只读**的磁盘用量与重复文件扫描工具,在 **Windows 上数字准确**。
常见工具会因为 junction(目录联接)和 NTFS 硬链接而重复计数,`diskscan` 专门解决这个问题。

## 为什么需要它

| 问题 | 例子 | 后果 |
| --- | --- | --- |
| 跟进了 junction / 符号链接 | `C:\Documents and Settings` → `C:\Users` | 整棵目录被重复统计(实测一块 300GB 盘多算 167GB) |
| 硬链接按路径累加 | `WinSxS`、模型缓存、包管理库 | 用量被高估 |

`diskscan` 不跟进任何重解析点(包括扫描根目录本身),按 `(卷号, 文件ID)` 对硬链接去重,
并同时给出「去重后」与「原始」两个口径,方便定位差额。

## 安装

```bash
pip install .
```

需要 Python 3.8+,无第三方依赖。

## 用法

```bash
diskscan usage C:\ --top 20                       # 空间都去哪了
diskscan dupes D:\ E:\Backup --min-size 200M      # 重复大文件(哈希校验)
diskscan dupes D:\ --fast                         # 仅按 文件名+大小 分组,更快
diskscan usage C:\ --json usage.json              # 输出 JSON
```

## 安全

只读取元数据(校验重复时读取文件内容),**不会删除、移动或修改任何文件**。是否删除重复文件由你决定。

## 开发

```bash
pip install -e .[dev]
pytest
```

测试会在 Windows 上创建真实的 junction 与硬链接,无需管理员权限。

## 许可证

MIT
