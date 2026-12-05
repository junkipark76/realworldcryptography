# 5장 키 교환

## 핵심 개념
- **디피-헬먼(DH)**: 두 사람이 공개 채널로 공개값만 주고받아 같은 비밀을 만든다. 유한체 DH(FFDH)와 타원곡선 DH(ECDH, X25519)가 있다.
- **그룹 선택**: FFDH는 안전 소수 p를 쓰는 표준 그룹(RFC 3526 MODP)을 쓰고, 생성원 g는 위수 q=(p-1)/2인 부분군을 생성한다.
- **공개키 검증**: 상대 공개값이 1, p-1처럼 작은 부분군에 속하면 공유 비밀이 공격자가 아는 값으로 고정된다(소부분군 공격). 받은 값은 반드시 검증한다.
- **KDF**: DH 결과는 균일한 키가 아니므로 HKDF로 세션 키를 뽑는다.
- **인증 없는 DH는 중간자(MITM)에 약하다**: 공개키를 누가 보냈는지 확인할 수 없으면 공격자가 양쪽과 각각 키를 맺는다. 서명(7장)이나 TLS(9장)로 인증한다.

## 파일
| 파일 | 내용 |
|---|---|
| `key_exchange.py` | RFC 3526 group 14 상수(`MODP_P`/`MODP_G`/`MODP_Q`, 11·15장에서 재사용), `hkdf`, `ffdh_keypair`/`validate_ffdh_public`/`ffdh_shared`, `x25519_session_key`, `p256_shared`. |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_modp_group_generator_has_order_q` | g^q ≡ 1 (mod p): 생성원이 위수 q 부분군에 속한다. |
| `test_ffdh_agreement` | 양쪽이 같은 FFDH 공유 비밀을 얻는다. |
| `test_ffdh_rejects_invalid_public_keys` | 0, 1, p-1, p 같은 잘못된 공개값을 거부한다. |
| `test_small_subgroup_forces_shared_secret_without_validation` | **공격 시연**: 검증을 끄고 공개값 p-1(위수 2)을 보내면 공유 비밀이 1 또는 p-1 둘 중 하나로 고정된다. |
| `test_x25519_session_key` | X25519 + HKDF로 같은 세션 키를 얻는다. |
| `test_unauthenticated_dh_is_vulnerable_to_mitm` | **공격 시연**: Mallory가 양쪽에 자기 공개키를 끼워 넣어 Alice·Bob과 각각 다른 키를 공유한다. |
| `test_p256_ecdh` | NIST P-256 ECDH. |

## 실행
```bash
pytest part1/ch05_key_exchange -v
```
