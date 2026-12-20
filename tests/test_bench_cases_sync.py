"""F-04 防漂移锚（T88）：build_cases.CASES 与冻结基准 cases.jsonl 同源。

行内容口径：cases.jsonl 为历史混合行尾（前 42 行 CRLF、后 21 行 LF；.gitattributes
显式 -text 禁转换），main() 的平台相关行尾不要求复现——本测试逐行比较 JSON 行内容，
不做全文字节比较，且绝不调用 main() 写盘（冻结集字节保持 accadd07…f375f）。

GPT143/144 四要求：①逐行 JSON 字符串全等（id/path/text/expect/kind/note/顺序/转义
全敏感）；②任一字段变化/增删/改序/单方维护必红（长度断言双方相等+zip 逐行）；
③不硬编码数量；④importlib 只读加载 + serialize(CASES)，不调 main()、不写盘。
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "build_cases_under_test", ROOT / "eval" / "pitax_bench" / "build_cases.py"
)
bc = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(bc)  # 只读加载；不调用 main()


def test_cases_definition_matches_frozen_jsonl_line_by_line():
    plan_lines = bc.serialize(bc.CASES).splitlines()
    frozen_lines = (ROOT / "eval" / "pitax_bench" / "cases.jsonl"
                    ).read_text(encoding="utf-8").splitlines()
    # 不硬编码数量：长度断言取双方相等，任一方单独增删即失败
    assert len(plan_lines) == len(frozen_lines), (
        f"build_cases 定义 {len(plan_lines)} 条 vs cases.jsonl {len(frozen_lines)} 行"
        "——任一方变化未同步（F-04 防漂移锚）")
    for i, (a, b) in enumerate(zip(plan_lines, frozen_lines), 1):
        assert a == b, (
            f"第 {i} 行不一致（id/path/text/expect/kind/note/顺序 任一漂移）:\n"
            f"  build_cases: {a[:120]}\n  frozen:     {b[:120]}")