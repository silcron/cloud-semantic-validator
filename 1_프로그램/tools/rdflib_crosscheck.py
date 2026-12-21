"""RDFLib + OWL-RL + pySHACL 교차검증 (선택 기능)

서비스 내장 엔진(JavaScript)과 같은 온톨로지·SHACL·SPARQL 파일을 표준 파이썬 라이브러리로 실행해
규칙 위반 대상이 같은지 비교하기 위한 스크립트다.

    pip install rdflib owlrl pyshacl
    node tools/export_kg.mjs web/scenarios/s2-errors.json > kg.ttl
    python tools/rdflib_crosscheck.py kg.ttl

주의: 보고서 작성 환경에서는 패키지 설치가 막혀 있어 이 스크립트를 실행해 보지 못했다(미검증).
"""
import re
import sys
from pathlib import Path

import owlrl
from pyshacl import validate as shacl_validate
from rdflib import Graph

ROOT = Path(__file__).resolve().parents[1] / "web"


def rule_blocks(text: str):
    prefixes = "\n".join(l for l in text.splitlines() if l.upper().startswith("PREFIX"))
    blocks, cur = [], None
    for line in text.splitlines():
        m = re.match(r"^#@rule\s+(\S+)\s+(\w+)", line)
        if m:
            cur = {"rule": m.group(1), "kind": m.group(2), "query": ""}
            blocks.append(cur)
        elif cur is not None and not line.startswith("#"):
            cur["query"] += line + "\n"
    for b in blocks:
        b["query"] = prefixes + "\n" + b["query"]
    return blocks


def main(abox_path: str) -> None:
    data = Graph()
    data.parse(ROOT / "ontology" / "ncp-vpc.ttl", format="turtle")
    data.parse(abox_path, format="turtle")
    shapes = Graph().parse(ROOT / "ontology" / "ncp-shapes.ttl", format="turtle")
    conforms, _, report_text = shacl_validate(data, shacl_graph=shapes, inference="none")
    print("SHACL conforms:", conforms)
    owlrl.DeductiveClosure(owlrl.OWLRL_Semantics).expand(data)
    print("추론 후 트리플 수:", len(data))
    for b in rule_blocks((ROOT / "rules" / "ncp-rules.rq").read_text(encoding="utf-8")):
        if b["kind"] != "violation":
            continue
        rows = list(data.query(b["query"]))
        if rows:
            focus = sorted({str(r[0]).split("#")[-1] for r in rows})
            print(f"{b['rule']} 위반 {len(rows)}행: {', '.join(focus)}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "kg.ttl")
