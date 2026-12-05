# 6장 비대칭 암호화와 하이브리드 암호화

## 핵심 개념
- **비대칭 암호화**: 공개키로 암호화, 개인키로 복호화. 느리고 메시지 크기 제한이 있어 보통 대칭 키를 감싸는 데만 쓴다.
- **교과서 RSA의 위험**: 패딩 없는 RSA(`m^e mod n`)는 결정적이고 가변적(malleable)이다. 암호문에 `k^e`를 곱하면 평문이 `k`배가 된다.
- **RSA-OAEP**: 무작위 패딩으로 위 문제를 해결한 표준. PKCS#1 v1.5 암호화는 Bleichenbacher 공격 때문에 피한다.
- **하이브리드 암호화(ECIES/HPKE 방식)**: 임시 X25519 키로 수신자와 DH → HKDF로 대칭 키 유도 → AEAD로 본문 암호화. 크기 제한이 없고 빠르다.

## 파일
| 파일 | 내용 |
|---|---|
| `asymmetric_hybrid.py` | `textbook_encrypt`/`decrypt`/`multiply`(가변성 시연), `rsa_oaep_encrypt`/`decrypt`, `hybrid_encrypt`/`hybrid_decrypt`(X25519 + HKDF + AEAD). |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_textbook_rsa_is_malleable` | **공격 시연**: 개인키 없이 암호문을 조작해 평문 1000을 3000으로 바꾼다. 같은 평문은 항상 같은 암호문(결정적). |
| `test_rsa_oaep` | OAEP 왕복. 같은 평문도 매번 다른 암호문이 나오고, 키보다 긴 메시지는 직접 암호화할 수 없다. |
| `test_hybrid_encryption_large_message` | RSA로는 불가능한 큰 메시지를 100KB 메시지를 하이브리드 방식으로 암호화. 다른 개인키로는 복호화 실패. |

## 실행
```bash
pytest part1/ch06_asymmetric_hybrid_encryption -v
```
