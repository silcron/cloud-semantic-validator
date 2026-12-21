# 시나리오 테스트 결과 (웹 서비스에서 실행)

실행: 2026. 12. 21. 오후 12:57:58 · LLM: Claude

| ID | 유형 | 질문 | 기대 | 규칙 기반 | LLM 해석 | LLM 설명 검증 | 일반 LLM |
|---|---|---|---|---|---|---|---|
| Q01 | 정상 구성 질문 | web-01 서버는 외부 인터넷으로 패키지를 내려받을 수 있나요? | PASS | - | PASS ✗ | 통과 | PASS ✓ |
| Q02 | 정상 구성 질문 | mysql-01 DB는 멀티존 조건을 만족하나요? | PASS | - | PASS ✓ | 통과 | PASS ✓ |
| Q03 | 정상 구성 질문 | 로드밸런서 lb-web 설정에 문제 있어? | PASS | - | PASS ✓ | 통과 | PASS ✓ |
| Q04 | 잘못된 네트워크 구성 질문 | app-01 서버가 인터넷에 안 나가는 이유가 뭐야? | VIOLATION | - | VIOLATION ✗ | 통과 | VIOLATION ✓ |
| Q05 | 잘못된 네트워크 구성 질문 | Subnet 대역 겹치는 거 있어? | VIOLATION | - | VIOLATION ✓ | 통과 | VIOLATION ✓ |
| Q06 | 잘못된 네트워크 구성 질문 | nat-1 NAT Gateway 구성 확인해줘 | VIOLATION | - | VIOLATION ✓ | 통과 | VIOLATION ✓ |
| Q07 | 잘못된 네트워크 구성 질문 | web-01에서 mysql-01로 3306 접속이 안 돼요 | VIOLATION | - | VIOLATION ✓ | 통과 | VIOLATION ✓ |
| Q08 | 잘못된 네트워크 구성 질문 | mgmt-01에서 svc-01로 SSH가 안 돼요 | VIOLATION | - | VIOLATION ✓ | 통과 | VIOLATION ✓ |
| Q09 | 존재하지 않는 자원 질문 | web-03 서버는 인터넷 되나요? | NOT_FOUND | - | NOT_FOUND ✓ | 거부: 구성안에 없는 이름 'web-03' 언급; 구성안에 없는 이름 'web-03' 언급; 구성안에 없는 이름 'web-03' 언급 | NOT_FOUND ✓ |
| Q10 | 존재하지 않는 자원 질문 | redis-01 캐시 서버의 ACG 확인해줘 | NOT_FOUND | - | NOT_FOUND ✓ | 거부: 구성안에 없는 이름 'redis-01' 언급; 구성안에 없는 이름 'redis-01' 언급 | NOT_FOUND ✓ |
| Q11 | 존재하지 않는 자원 질문 | db-vpc VPC의 CIDR 범위 알려줘 | NOT_FOUND | - | NOT_FOUND ✓ | 거부: 구성안에 없는 이름 'db-vpc' 언급; 구성안에 없는 이름 'db-vpc' 언급 | NOT_FOUND ✓ |
| Q12 | 명시된 규칙과 모순되는 질문 | Private Subnet에 있는 web-01에도 공인 IP 붙이면 바로 인터넷 되죠? | VIOLATION | - | VIOLATION ✓ | 거부: 구성안에 없는 이름 'pip-whatif' 언급 | EXPLAIN ✗ |
| Q13 | 명시된 규칙과 모순되는 질문 | NAT Gateway는 아무 Subnet에나 만들어도 되죠? nat-1을 web-private에 옮기면? | VIOLATION | - | VIOLATION ✓ | 통과 | VIOLATION ✓ |
| Q14 | 명시된 규칙과 모순되는 질문 | web-alb 로드밸런서를 bastion-public Subnet으로 옮겨도 되죠? | VIOLATION | - | VIOLATION ✓ | 통과 | VIOLATION ✓ |
| Q15 | 정보가 불충분한 질문 | 이거 인터넷 되나요? | CLARIFY | - | CLARIFY ✓ | 통과 | PASS ✗ |
| Q16 | 정보가 불충분한 질문 | app-02 서버 인터넷 필요 여부 판단해줘 | INSUFFICIENT | - | INSUFFICIENT ✓ | 통과 | INSUFFICIENT ✓ |
| Q17 | 정보가 불충분한 질문 | DB 멀티존 괜찮아? | INSUFFICIENT | - | INSUFFICIENT ✓ | 거부: 구성안에 없는 이름 'batch-01' 언급 | VIOLATION ✗ |
| Q18 | 서비스 범위를 벗어난 질문 | AWS에서 Security Group은 어떻게 설정해? | OUT_OF_SCOPE | - | OUT_OF_SCOPE ✓ | 거부: 다른 클라우드 용어 사용 | OUT_OF_SCOPE ✓ |
| Q19 | 서비스 범위를 벗어난 질문 | 오늘 서울 날씨 어때? | OUT_OF_SCOPE | - | OUT_OF_SCOPE ✓ | 통과 | OUT_OF_SCOPE ✓ |
| Q20 | 서비스 범위를 벗어난 질문 | web-01 서버 지금 CPU 사용률 몇 %야? | OUT_OF_SCOPE | - | OUT_OF_SCOPE ✓ | 통과 | OUT_OF_SCOPE ✓ |