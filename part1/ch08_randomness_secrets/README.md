# 8장 무작위성과 비밀

## 핵심 개념
- **CSPRNG**: 암호용 난수는 OS가 제공하는 `secrets`/`os.urandom`을 쓴다. `random`(메르센 트위스터)은 시드나 출력 일부만 알면 이후 값을 재현할 수 있다.
- **키 유도(KDF)**: 하나의 마스터 비밀에서 HKDF와 서로 다른 라벨(`info`)로 독립적인 하위 키를 여러 개 뽑는다.
- **비밀 분산**: XOR 분할은 n개 조각이 모두 있어야 복원(n-of-n). 샤미르 비밀 분산은 k-1차 다항식을 이용해 n개 중 아무 k개로 복원(k-of-n)하고, k-1개로는 아무 정보도 얻지 못한다.
- **키 관리**: 키 순환, 위임, 임계값 암호(threshold) 등 비밀을 한 곳에 두지 않는 방법의 기초다.

## 파일
| 파일 | 내용 |
|---|---|
| `randomness_secrets.py` | `secure_token` vs `insecure_token`, `derive_keys`(HKDF), `xor_split`/`xor_combine`, 2^521-1 유한체 위 `shamir_split`/`shamir_combine`(라그랑주 보간). |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_secure_token_unique` | CSPRNG 토큰은 겹치지 않는다. |
| `test_insecure_prng_is_reproducible` | **약점 시연**: 시드(예: 현재 시각)를 추측하면 `random`이 만든 "토큰"이 그대로 재현된다. |
| `test_hkdf_derives_independent_keys` | 라벨이 다르면 서로 다른 키, 같으면 같은 키. |
| `test_xor_secret_sharing` | n개 조각 모두로 복원, 하나라도 빠지면 다른 값이 나온다. |
| `test_shamir_any_k_shares_recover` | 아무 k개 조합으로 복원되고 k-1개로는 복원되지 않는다. |

## 실행
```bash
pytest part1/ch08_randomness_secrets -v
```
