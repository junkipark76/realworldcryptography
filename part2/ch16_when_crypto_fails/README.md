# 16장 암호가 실패할 때

올바른 기본 요소를 **잘못 쓰면** 생기는 대표 사고를 직접 공격해 본다. 모든 예제는 "공격 성공 + 올바른 사용법" 쌍으로 구성되어 있다.

## 핵심 개념
- **암호 실패의 대부분은 수학이 아니라 사용 실수**다: 인증 없는 암호화, nonce 재사용, 유연하게 설계된 프로토콜, 나쁜 난수.
- **패딩 오라클**: 인증 없는 CBC를 쓰면서 "패딩 오류"를 다른 오류와 구분해 알려 주면, 공격자는 바이트당 최대 256번 질의로 평문 전체를 복호화한다. 대응: AEAD(4장)나 Encrypt-then-MAC.
- **nonce 재사용**: CTR/GCM은 (키, nonce)마다 같은 키스트림을 만든다. 평문 하나를 알면 같은 nonce로 암호화된 다른 평문을 그대로 복구한다.
- **JWT 알고리즘 혼동**: 토큰 헤더의 `alg`를 믿고 검증 알고리즘을 고르면 `alg=none`으로 서명을 건너뛰거나, RS256 공개키를 HS256의 HMAC 키로 써서 위조할 수 있다. 대응: 서버가 알고리즘과 키를 고정한다.
- **나쁜 난수와 RSA**: 엔트로피가 부족한 기기들이 같은 소수를 생성하면 `gcd(n1, n2)` 한 번으로 두 키가 모두 인수분해된다(2012년 인터넷 전수 조사 사례).

## 파일
| 파일 | 내용 |
|---|---|
| `crypto_failures.py` | `cbc_encrypt`·`make_padding_oracle`·`padding_oracle_attack`(4장 `pkcs7` 재사용), `ctr_encrypt`·`recover_with_known_plaintext`, `jwt_sign_rs256`·`jwt_verify_naive`(취약)·`jwt_verify_pinned`(안전)·`forge_alg_none`·`forge_hs256_with_public_key`, `factor_shared_primes`·`private_key_from_factors`. |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_padding_oracle_decrypts_without_key` | **공격 시연**: 패딩 오라클만으로 키 없이 평문 전체를 복호화. |
| `test_ctr_nonce_reuse_leaks_plaintext` | **공격 시연**: 알려진 평문 하나로 같은 nonce의 다른 평문(비밀번호)을 복구. |
| `test_gcm_nonce_reuse_same_keystream` | GCM도 nonce를 재사용하면 똑같이 평문이 샌다(인증 태그 위조도 가능해진다). |
| `test_jwt_normal_flow` | 정상 RS256 토큰은 두 검증기 모두 통과. |
| `test_jwt_alg_none_bypass` | **공격 시연**: `alg=none` 토큰으로 `admin: true` 획득. 고정 검증기는 거부. |
| `test_jwt_key_confusion` | **공격 시연**: 공개키 PEM을 HMAC 키로 쓴 HS256 토큰이 취약 검증기를 통과. 고정 검증기는 거부. |
| `test_shared_prime_rsa_keys_are_factored` | **공격 시연**: 소수를 공유한 두 모듈러스를 GCD로 인수분해하고, 복원한 개인키로 서명까지 위조. 무관한 키는 안전. |

## 실행
```bash
pytest part2/ch16_when_crypto_fails -v
```
