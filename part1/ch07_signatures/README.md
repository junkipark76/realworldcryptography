# 7장 서명과 영지식 증명

## 핵심 개념
- **전자 서명**: 개인키로 서명, 공개키로 누구나 검증. 무결성 + 출처 + 부인 방지. 공개키 기반구조(PKI)의 기반이다.
- **영지식 증명과 슈노르 식별 프로토콜**: 비밀 x를 드러내지 않고 `Y = g^x`의 x를 안다는 것을 커밋–챌린지–응답으로 증명한다.
- **피아트–샤미르 변환**: 검증자의 무작위 챌린지를 해시로 대신하면 비대화형 증명, 즉 슈노르 서명이 된다.
- **표준 서명**: RSA-PSS, ECDSA(P-256), EdDSA(Ed25519). Ed25519는 nonce를 결정적으로 만들어 구현 실수를 줄인다.
- **ECDSA nonce 재사용**: 서로 다른 두 메시지에 같은 k를 쓰면 두 식을 연립해 개인키가 바로 나온다(PS3 사건).

## 파일
| 파일 | 내용 |
|---|---|
| `signatures.py` | 라이브러리 기반 `ed25519_demo`, `ecdsa_p256_sign`/`verify`, `rsa_pss_sign`/`verify`. 5장 MODP 그룹 위의 `SchnorrProver`/`schnorr_check`(대화형)와 `schnorr_sign`/`schnorr_verify`(피아트–샤미르). |
| `ecdsa_pure.py` | 순수 Python P-256 ECDSA(점 덧셈·스칼라 곱·서명·검증)와 `recover_key_from_nonce_reuse`. 상수 시간이 아니므로 학습용. |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_ed25519`, `test_ecdsa_p256`, `test_rsa_pss` | 각 표준 서명의 서명·검증, 변조 메시지 거부. |
| `test_schnorr_identification_protocol` | 대화형 영지식 식별: 비밀 x를 아는 증명자는 통과, 무작위 응답은 실패. |
| `test_schnorr_signature_fiat_shamir` | 해시로 챌린지를 만든 슈노르 서명. |
| `test_pure_ecdsa_curve_and_public_key_match_library` | 직접 구현한 P-256 연산이 라이브러리 공개키와 일치. |
| `test_pure_ecdsa_signature_verified_by_library` | 직접 만든 ECDSA 서명을 `cryptography`가 검증한다. |
| `test_ecdsa_nonce_reuse_leaks_private_key` | **공격 시연**: 같은 nonce로 만든 서명 두 개에서 개인키를 복구한다. |

## 실행
```bash
pytest part1/ch07_signatures -v
```
