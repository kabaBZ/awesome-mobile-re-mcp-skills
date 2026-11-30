# Contributing Guide / 贡献指南

感谢你对 **Awesome Mobile Reverse Engineering MCP & Agent Skills** 的关注与贡献！欢迎通过 Issue 或 Pull Request 补充你实测好用的逆向 MCP Server、配置方案或原创 `SKILL.md`。

---

## 收录标准（Pull Request Checklist）

提交新的 **MCP Server** 或 **Agent Skill** 前，请确认满足以下 4 条标准：

1. **真实可用且仓库存活**：GitHub 仓库公开可访问，提供清晰的安装与启动说明，不收录空壳仓库或失效死链。
2. **附带实战避坑说明（拒绝纯贴链接）**：请在表格中注明对口引擎版本（如 IDA 9.x / Frida 17.x / JADX）、常见配置坑点（如端口冲突、Token 消耗、真机连接注意事项）。
3. **`SKILL.md` 格式规范**：新增内置 Skill 需放在 `skills/<kebab-case-name>/SKILL.md`，顶部包含合法的 YAML Frontmatter（`name` 与 `description`），并能通过本仓库 GitHub Actions 自动校验。
4. **严格遵守合法授权边界**：仅收录用于合法授权安全审计、防御加固、学术研究与 CTF 的通用工程工具；**严禁提交针对特定商业产品的破解脚本、黑灰产绕过载荷或绕过 AI 模型安全护栏的越狱提示词（LLM Jailbreaks）**。

---

## 本地自检命令

提交 PR 前可在仓库根目录运行内置校验：

```bash
python3 -c "
import json, glob
for f in glob.glob('configs/*.json') + ['plugin.json', '.claude-plugin/plugin.json']:
    json.load(open(f, encoding='utf-8'))
for s in glob.glob('skills/*/SKILL.md'):
    txt = open(s, encoding='utf-8').read()
    assert txt.startswith('---\nname:') and 'description:' in txt.split('---')[1], s
print('All JSON configs and SKILL.md files passed validation!')
"
```
