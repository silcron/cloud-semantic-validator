// 구성안(JSON)을 RDF(Turtle)로 내보낸다. RDFLib·Protégé 교차검증용.
// 사용: node tools/export_kg.mjs web/scenarios/s2-errors.json > kg.ttl   (--inferred 를 붙이면 추론 결과 포함)
import { readFileSync } from 'node:fs';
import { loadKnowledge, validate, exportKG } from '../web/js/validator.js';
const R = p => readFileSync(new URL('../web/' + p, import.meta.url), 'utf8');
const file = process.argv[2]; if (!file) { console.error('사용: node tools/export_kg.mjs <구성안.json> [--inferred]'); process.exit(1); }
const kb = loadKnowledge({ ontologyTtl: R('ontology/ncp-vpc.ttl'), shapesTtl: R('ontology/ncp-shapes.ttl'), rulesText: R('rules/ncp-rules.rq') });
const rep = validate(kb, JSON.parse(readFileSync(file, 'utf8')));
process.stdout.write(exportKG(rep, process.argv.includes('--inferred') ? 'inferred' : 'asserted'));
