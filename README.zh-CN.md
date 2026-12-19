# APTChecker（中文说明）

**基于工具调用的多智能体大模型智能合约审计工具。** English version: [README.md](README.md)

## 它做什么

对一个 Solidity 合约，APTChecker 让几个 LLM 智能体协作审计：

1. **Auditor（审计员）智能体**：2–3 个，各自用不同"视角"（通用 / 资金流与权限 / EVM 与 Solidity 陷阱）审计。
   它们可以调用工具：列出函数、读取函数源码、按行读取、正则搜索，以及按需运行 **Slither** 和 **Mythril**。
   最后通过 `submit_findings` 提交结构化结果（函数、类别、严重度、行号、原因、利用场景、修复建议）。
2. **Critic（审查员）智能体**：逐条复核所有候选漏洞（包括静态分析工具的原始结果），按编号给出
   正确性 / 严重性 / 可获利性（0–9）评分和结论（confirmed / plausible / rejected）。
3. **Ranker（排序器）**：按 `0.5·正确性 + 0.25·严重性 + 0.25·可获利性` 排序，并合并重复项（同函数同类别）。
4. 输出 Markdown、JSON、SARIF（可直接用于 GitHub Code Scanning）。

支持的大模型：默认 Claude（`claude-opus-5-5`），也支持 OpenAI 以及所有兼容 OpenAI 接口的服务
（DeepSeek、OpenRouter、xAI、Ollama、vLLM 等），用 `--provider` / `--model` 切换。

## 安装

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[static,openai]"
```

Mythril 可选（`pip install mythril`，建议装在单独的虚拟环境里，保证 `myth` 在 PATH 上即可）。
编译器版本会根据合约的 `pragma` 自动选择，并通过 `solc-select` 自动安装。

**密钥**：Claude 可以用 `ant auth login` 登录，或者设置 `ANTHROPIC_API_KEY`；其它服务设置对应的
`OPENAI_API_KEY`、`DEEPSEEK_API_KEY` 等。可以写在 `.env` 文件里（已被 `.gitignore` 忽略，不会上传）。
运行 `aptchecker doctor` 检查环境。

## 使用

```bash
aptchecker audit path/to/Token.sol --print                       # 默认：Claude，2 个审计员，Slither 作为工具
aptchecker audit Token.sol --auditors 3 --static slither mythril --format md json sarif
aptchecker audit Token.sol --provider deepseek                    # 切换模型
aptchecker audit Token.sol --provider ollama --model qwen2.5-coder:32b
aptchecker static Token.sol --tools slither mythril               # 只跑静态分析
```

## 评测

`data/` 下是 88 个带标签的漏洞合约（SWC Registry、CVE 合约、SolidiFI），数据修复记录见
[data/README.md](data/README.md)。

```bash
aptchecker bench --out results/runs/claude --jobs 4     # 在整个数据集上跑（可断点续跑）
aptchecker eval results/runs/claude                      # 计算 hit@k、MRR 等
python scripts/static_baseline.py --tools slither   # see results/README.md about Mythril
python scripts/legacy_v1_eval.py                         # 重新评估 2024 年 v1 原型的输出
python scripts/make_tables.py --paper ../paper           # 生成论文里的表格和数字
```

## 和 2024 年 v1 相比修了什么

* 源码里写死的 API Key 已删除，只从环境变量读取（**旧 Key 请到 OpenAI 后台作废**）。
* Critic 评分以前按列表位置 `zip` 对齐，漏一条就会全部错位；现在按编号对齐，缺的会要求补交。
* API 出错时以前会静默写出空结果（有一次运行 20 个结果文件全是空的）；现在错误会记录在报告里。
* Slither 以前固定用 solc 0.4.24、靠 shell 脚本和 LLM 重新整理彩色终端输出；现在用 JSON 输出，按 pragma 选编译器。
* Mythril 以前用正则解析文本输出；现在用 JSON 输出。
* 以前把代码压成一行再发给模型，丢失了行号；现在保留带行号的源码。
* 旧 Web 演示里的 Node 服务会把用户传入的文件名直接拼进 shell 命令（命令注入）；v2 不再包含该演示。
* 数据集：修复了 4 个标签键不匹配、1 个重复合约（2021-3006 与 2020-35962 完全相同）、3 个无合约的标签。

## 测试

```bash
pip install -e ".[dev]" && pytest -q    # 离线测试，用脚本化的假模型，不需要 API Key
```
