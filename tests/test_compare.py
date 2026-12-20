import json
from pathlib import Path

from aptchecker.cli import main
from aptchecker.eval import load_dataset
from aptchecker.eval.runs import comparison_table, score_run, subsets_present
from aptchecker.models import AuditReport, Finding, RankedFinding, TokenUsage

DATA = Path(__file__).parents[1] / "data"

HIT = Finding(function_name="migrateTo", vulnerability="Anyone can drain the wallet", category="access_control")
MISS = Finding(function_name="deposit", vulnerability="Event not emitted", category="other")
OVERFLOW = Finding(function_name="buy", vulnerability="Integer overflow in price", category="integer_overflow")


def _write(run_dir: Path, sample_id: str, findings: list[Finding], tokens: int = 100) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    ranked = [RankedFinding(rank=i, score=9 - i, finding=f) for i, f in enumerate(findings, 1)]
    report = AuditReport(contract=f"{sample_id}.sol", provider="scripted", model="m", ranked=ranked,
                         candidates=findings, usage=TokenUsage(input_tokens=tokens, output_tokens=tokens // 10))
    (run_dir / f"{sample_id}.json").write_text(report.model_dump_json())


def _runs(tmp_path):
    # SWC-105-2 is the Wallet (unprotected withdrawal), SWC-101-1 an integer overflow
    full, ablation = tmp_path / "full", tmp_path / "no-critic"
    _write(full, "SWC-105-2", [HIT, MISS])
    _write(full, "SWC-101-1", [OVERFLOW])
    _write(ablation, "SWC-105-2", [MISS, HIT], tokens=50)
    _write(ablation, "SWC-101-1", [MISS])
    return full, ablation


def test_score_run(tmp_path):
    full, _ = _runs(tmp_path)
    score = score_run(full, load_dataset(DATA))
    s = score.summaries["all"]
    assert s.n == 2 and s.hits_at[1] == 2 and s.mrr == 1.0
    assert score.tokens == 2 * (100 + 10)
    assert len(score.missing) == 86  # every other benchmark contract has no report in this folder
    assert subsets_present([score]) == ["all", "swc"]


def test_markdown_table_marks_the_best_run(tmp_path):
    full, ablation = _runs(tmp_path)
    samples = load_dataset(DATA)
    table = comparison_table([score_run(full, samples), score_run(ablation, samples)])
    lines = table.splitlines()
    assert lines[0] == "| Run | n | hit@1 | hit@3 | hit@5 | any | MRR | findings | tokens |"
    # a tie (both runs list 1.5 findings per contract) is bold in both rows
    assert lines[2] == "| full | 2 | **100.0** | **100.0** | **100.0** | **100.0** | **1.000** | **1.5** | 220 |"
    assert lines[3] == "| no-critic | 2 | 0.0 | 50.0 | 50.0 | 50.0 | 0.250 | **1.5** | 165 |"


def test_latex_table(tmp_path):
    full, ablation = _runs(tmp_path)
    samples = load_dataset(DATA)
    table = comparison_table([score_run(full, samples, name="full_run"), score_run(ablation, samples)], fmt="latex")
    rows = table.splitlines()
    assert rows[0].startswith("% Run & n & hit@1")
    assert rows[1].startswith("full\\_run & 2 & \\textbf{100.0}") and rows[1].endswith("\\\\")


def test_compare_command(tmp_path, capsys):
    full, ablation = _runs(tmp_path)
    out = tmp_path / "table.md"
    assert main(["compare", str(full), str(ablation), "--names", "Full", "No critic", "--dataset", str(DATA),
                 "--subset", "each", "--out", str(out)]) == 0
    text = out.read_text()
    assert "### all" in text and "### swc" in text and "| No critic | 2 |" in text
    assert main(["compare", str(full), "--names", "a", "b", "--dataset", str(DATA)]) == 2


def test_eval_command_still_writes_metrics(tmp_path, capsys):
    full, _ = _runs(tmp_path)
    assert main(["eval", str(full), "--dataset", str(DATA)]) == 0
    printed = capsys.readouterr().out
    assert printed.splitlines()[1].split()[:3] == ["all", "2", "1.000"]
    metrics = json.loads((full / "metrics.json").read_text())
    assert metrics["summary"]["all"]["n"] == 2
