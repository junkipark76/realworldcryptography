# 10장 종단 간 암호화(E2EE)

## 핵심 개념
- **E2EE**: 서버를 거쳐도 서버는 내용을 볼 수 없고 양 끝 사용자만 복호화한다. 남는 문제는 "상대 공개키를 어떻게 믿나"이다.
- **신뢰 모델**: PGP의 신뢰의 웹, SSH식 TOFU(처음 본 키를 믿고 이후 바뀌면 경고), Signal의 안전 번호(양쪽 공개키로 만든 지문을 대면 비교).
- **X3DH**: 상대가 오프라인이어도 서버에 올려 둔 사전 키 묶음(신원 키, 서명된 사전 키, 일회용 사전 키)으로 비동기 키 합의를 한다. 서명된 사전 키를 검증해 서버의 바꿔치기를 막는다.
- **Double Ratchet**: 메시지마다 대칭 래칫(KDF 체인)으로 새 키를 만들고, 답장이 오갈 때마다 DH 래칫으로 루트 키를 갱신한다.
  - **전방 비밀성**: 지금 키가 털려도 과거 메시지는 안전(사용한 키는 폐기).
  - **침해 후 보안(PCS)**: 상태가 털려도 새 DH가 섞이면 이후 메시지는 다시 안전해진다.
  - 순서가 뒤바뀐 메시지는 건너뛴 키를 잠시 저장해 처리한다(`MAX_SKIP`).

## 파일
| 파일 | 내용 |
|---|---|
| `e2ee.py` | `fingerprint`(안전 번호), `TofuStore`, `PrekeyBundleOwner`·`x3dh_initiate`·`x3dh_respond`(X3DH), `kdf_rk`·`kdf_ck`·`DoubleRatchet`(Signal 명세 구조), `start_session`(X3DH → Double Ratchet 연결). |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_fingerprint_is_symmetric_and_detects_mitm` | 양쪽이 같은 지문을 보고, 중간자가 있으면 지문이 달라진다. |
| `test_tofu_warns_on_key_change` | 처음 본 키 `new`, 같은 키 `ok`, 바뀐 키 `changed` 경고. |
| `test_x3dh_agreement_and_opk_is_consumed` | 같은 공유 키 합의, 일회용 사전 키는 한 번 쓰면 사라져 재생 불가. |
| `test_x3dh_rejects_forged_signed_prekey` | **공격 시연**: 서버가 사전 키를 바꿔치기하면 서명 검증에서 거부. |
| `test_double_ratchet_conversation` | 번갈아 주고받는 대화. |
| `test_double_ratchet_out_of_order` | 메시지가 2, 0, 3, 1 순서로 도착해도 모두 복호화. |
| `test_forward_secrecy_old_message_keys_are_gone` | 한 번 복호화한 메시지 키는 폐기되어 다시 풀 수 없다. |
| `test_post_compromise_security` | **공격 시연**: 훔친 체인 키로는 DH 래칫 이후 메시지를 풀 수 없다. |
| `test_tampered_header_rejected` | 헤더(`pn`) 조작 시 AEAD 검증 실패. |

## 실행
```bash
pytest part2/ch10_e2ee -v
```
