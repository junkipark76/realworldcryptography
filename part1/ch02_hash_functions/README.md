# 2장 해시 함수

## 핵심 개념
- **해시 함수의 보안 속성**: 역상 저항성, 제2 역상 저항성, 충돌 저항성. 출력 길이가 n비트면 충돌은 생일 공격으로 약 2^(n/2)번 만에 찾는다.
- **머클-담금질(Merkle–Damgård) 구조**: SHA-2는 패딩된 메시지를 블록 단위로 압축 함수에 넣는다. 최종 상태가 곧 다이제스트라서 3장의 길이 확장 공격이 가능하다.
- **SHA-3와 XOF**: 스펀지 구조. SHAKE는 원하는 길이만큼 출력을 뽑는 확장 출력 함수다.
- **모호하지 않은 인코딩**: 여러 값을 단순 연결해 해시하면 경계가 모호해 서로 다른 입력이 같은 해시를 낸다. 길이 접두사(TupleHash 방식)로 해결한다.
- **비밀번호 해시**: 일반 해시는 너무 빨라 무차별 대입에 약하다. scrypt/Argon2 같은 느리고 메모리를 많이 쓰는 함수와 솔트를 쓴다.

## 파일
| 파일 | 내용 |
|---|---|
| `sha256_pure.py` | 순수 Python SHA-256. 압축 함수·패딩을 직접 구현하고, 내부 상태를 외부에서 지정할 수 있어 3장 길이 확장 공격에 재사용한다. |
| `hash_functions.py` | 커밋먼트(`commit`/`verify_commitment`), 모호한 연결 vs `tuple_hash`, 잘린 해시 생일 충돌(`find_truncated_collision`), SHAKE XOF(`xof`), scrypt 비밀번호 해시(`hash_password`/`verify_password`). |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_pure_sha256_matches_hashlib` | 직접 구현한 SHA-256이 `hashlib`과 같은 값을 낸다. |
| `test_sha256_avalanche` | 입력 1비트만 바꿔도 출력 비트의 약 절반이 바뀐다(눈사태 효과). |
| `test_commitment` | 해시 커밋먼트로 값을 숨겼다가 공개·검증한다. 다른 값으로는 열 수 없다. |
| `test_tuple_hash_removes_ambiguity` | `"ab"+"c"`와 `"a"+"bc"`가 단순 연결에선 같은 해시, 길이 접두사를 쓰면 다른 해시. |
| `test_birthday_collision_on_truncated_hash` | 24비트로 자른 해시는 약 2^12번 시도로 충돌이 난다(생일 공격). |
| `test_xof_prefix_property` | SHAKE의 짧은 출력은 긴 출력의 접두사다. |
| `test_password_hashing` | scrypt + 솔트로 저장·검증. 틀린 비밀번호는 거부되고, 같은 비밀번호도 솔트가 달라 저장값이 다르다. |

## 실행
저장소 루트에서:
```bash
pytest part1/ch02_hash_functions -v
pytest part1/ch02_hash_functions -k birthday -v   # 특정 테스트만
```
