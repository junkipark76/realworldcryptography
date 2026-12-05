# 14장 포스트 양자 암호

## 핵심 개념
- **양자 컴퓨터의 위협**: 쇼어 알고리즘은 RSA·DH·ECC의 기반인 인수분해·이산 로그를 다항 시간에 푼다. 핵심은 **위수(주기) 찾기**이고, 그것만 양자로 빨라지면 나머지는 고전 계산이다. 그로버 알고리즘은 대칭 키·해시의 보안을 절반으로 줄이므로 키 길이를 두 배로 하면 된다.
- **해시 기반 서명**: 해시 함수의 안전성만 가정한다.
  - **Lamport**: 비트마다 비밀값 두 개 중 하나를 공개하는 일회용 서명. 키를 재사용하면 위조된다.
  - **WOTS**: 해시 체인으로 서명 크기를 줄인다. 체크섬이 없으면 체인을 더 진행해 다른 메시지를 위조할 수 있다.
  - **머클 서명(XMSS·SPHINCS+의 원형)**: 일회용 키 여러 개를 머클 트리로 묶어 공개키 하나로 만든다. 사용한 키를 기억해야 하는 상태 유지형이다.
- **격자 기반 암호**: LWE(Learning With Errors)는 `b = A·s + e`에서 s를 찾는 문제다. 작은 오차 e가 없으면 단순 선형대수로 풀린다. ML-KEM(Kyber)과 ML-DSA(Dilithium)가 이 계열의 NIST 표준이다.

## 파일
| 파일 | 내용 |
|---|---|
| `post_quantum.py` | `find_order`·`shor_classical`(쇼어의 고전적 뼈대), `lamport_*`·`lamport_forge_after_reuse`, `wots_*`(체크섬 `wots_digits`, 위조 시도 `wots_raise`), `MerkleSigner`·`merkle_sig_verify`, Regev LWE `lwe_keygen`/`lwe_encrypt`/`lwe_decrypt`와 가우스 소거 `solve_mod_q`, 라이브러리 `mlkem_roundtrip`(ML-KEM-768)·`mldsa_sign_verify`(ML-DSA-65). |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_shor_factoring_via_order_finding` | 위수만 찾으면 15, 21, 3233이 인수분해된다. |
| `test_lamport_sign_verify` | Lamport 서명·검증. |
| `test_lamport_key_reuse_enables_forgery` | **공격 시연**: 한 키로 서명 12개를 만들면 노출된 비밀값을 조합해 새 메시지를 위조한다. |
| `test_wots_sign_verify` | WOTS(w=16, 숫자 64개 + 체크섬 3개 = 67개 체인) 서명·검증. |
| `test_wots_checksum_blocks_raising_attack` | **공격 시연**: 체크섬이 없으면 체인을 한 칸 올려 위조 성공, 체크섬이 있으면 실패. |
| `test_merkle_signature_scheme` | 루트 하나로 메시지 4개를 서명, 일회용 키를 다 쓰면 더 서명할 수 없다. |
| `test_lwe_encryption` | 장난감 LWE로 비트 암호화·복호화. |
| `test_lwe_without_noise_is_linear_algebra` | **공격 시연**: 오차가 없으면 가우스 소거로 비밀 s를 바로 구한다. 오차가 있으면 실패. |
| `test_mlkem768`, `test_mldsa65` | 표준 ML-KEM-768(암호문 1088바이트), ML-DSA-65(서명 3309바이트). |

> `test_mlkem768`, `test_mldsa65`는 ML-KEM/ML-DSA를 지원하는 `cryptography` 버전(빌드)에서만 실행되고, 없으면 skip된다.

## 실행
```bash
pytest part2/ch14_post_quantum -v
pytest part2/ch14_post_quantum -v -rs   # skip 사유 확인
```
