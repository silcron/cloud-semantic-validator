import { readFileSync } from 'node:fs';
import { loadKnowledge } from '../web/js/validator.js';
const R = p => readFileSync(new URL('../web/' + p, import.meta.url), 'utf8');
export const kb = () => loadKnowledge({ ontologyTtl: R('ontology/ncp-vpc.ttl'), shapesTtl: R('ontology/ncp-shapes.ttl'), rulesText: R('rules/ncp-rules.rq') });
export const scenario = n => JSON.parse(R('scenarios/' + n));
