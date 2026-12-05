# 12장 암호화폐

> 처음 보는 분은 그림 동화부터: [`visual_guide.html`](visual_guide.html) (브라우저로 열기, 오프라인 동작). 사토시가 첫 블록을 캐고 비트코인이 세상으로 퍼지는 이야기를 따라가며 해시·서명·채굴·변조·머클 증명·이중 지불을 직접 눌러 봅니다.

## 핵심 개념
- **분산 원장**: 서로 믿지 않는 참여자들이 같은 거래 기록에 합의하는 문제. 비잔틴 합의 문제의 한 형태다.
- **서명된 거래**: 주소는 공개키(비트코인에서는 공개키의 해시)이고, 돈을 보내려면 개인키로 거래에 서명한다. nonce로 같은 거래의 재전송을 막는다.
- **머클 트리**: 블록의 모든 거래를 루트 해시 하나로 요약한다. 특정 거래가 포함됐음을 log₂(n)개 해시로 증명한다(경량 클라이언트). 리프·내부 노드에 다른 접두사를 붙여 2차 역상 공격을 막는다.
- **작업 증명(PoW)과 블록체인**: 블록 헤더 해시가 목표값보다 작아질 때까지 nonce를 찾는다. 각 블록이 이전 블록 해시를 담아 과거를 바꾸면 이후 블록을 전부 다시 채굴해야 한다. 가장 많은 작업이 쌓인 체인이 정답이다.
- **이중 지불**: 같은 돈을 두 번 쓰는 시도. 잔액·nonce 검사와 합의로 막는다.

## 파일
| 파일 | 내용 |
|---|---|
| `visual_guide.html` | 입문자용 그림 동화 "사토시와 첫 번째 비트코인". 2008년 금융위기부터 제네시스 블록, 첫 거래, 피자 데이까지 10장면. 채굴·블록 변조·머클 증명을 직접 조작. 지문은 브라우저에서 실제 이중 SHA-256으로 계산. |
| `cryptocurrency.py` | 이중 SHA-256 `h`, `merkle_root`/`merkle_proof`/`merkle_verify`, Ed25519 `Wallet`과 `tx_valid_signature`, `Block`·`mine`·`meets_target`(PoW), `Chain`(잔액·nonce 검증, `validate`, 누적 작업량 `work`). |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_merkle_inclusion_proofs` | 거래 7개 트리에서 각 거래가 해시 3개짜리 증명으로 포함 검증된다. 없는 거래는 실패. |
| `test_proof_of_work_target` | 채굴된 블록 해시가 난이도(선행 0비트) 조건을 만족. |
| `test_payments_and_balances` | 채굴 보상과 송금 후 잔액이 맞고 체인이 유효하다. |
| `test_double_spend_and_replay_rejected` | **공격 시연**: 이미 쓴 nonce의 거래 재전송, 잔액 초과 지불이 거부된다. |
| `test_forged_signature_rejected` | Bob의 서명으로 Alice 돈을 쓰려는 거래 거부. |
| `test_tampering_with_history_is_detected` | 과거 거래 금액을 바꾸면 머클 루트·블록 해시 연결이 깨져 `validate()` 실패. |
| `test_longest_chain_has_more_work` | 긴 체인이 더 많은 누적 작업량을 가진다. |

## 실행
```bash
pytest part2/ch12_cryptocurrency -v
```
