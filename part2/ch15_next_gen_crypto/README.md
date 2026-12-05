# 15장 차세대 암호

## 핵심 개념
- **다자간 계산(MPC)**: 여러 참여자가 각자의 입력을 숨긴 채 함수 결과만 함께 계산한다.
  - **가법 비밀 분산**: 값을 합이 원래 값이 되는 무작위 조각으로 나눈다. 조각끼리 더하면 덧셈이 그대로 된다.
  - **Beaver 삼중항**: 미리 나눠 둔 `(a, b, c=ab)`를 이용해 비밀 분산된 값끼리 곱한다.
  - **사적 집합 교집합(PSI)**: `(H(x)^a)^b = (H(x)^b)^a`를 이용해 교집합만 알아내고 나머지 원소는 숨긴다.
- **동형 암호**: 암호문 상태로 계산한다.
  - **Paillier**: 덧셈 동형. 전자 투표 집계 등에 쓴다.
  - **FHE**: 덧셈·곱셈 모두 가능. 연산마다 잡음이 커져 한계를 넘으면 복호화가 깨지므로 부트스트래핑이 필요하다.
- **영지식 증명(zk-SNARK)**: 비밀(witness)을 드러내지 않고 그 값을 안다고 증명한다. 계산을 산술 회로 → R1CS(제약식) → QAP(다항식)로 바꾸고, 다항식 나눗셈이 성립하는지를 무작위 한 점에서 검사한다(슈바르츠–지펠 보조정리).

## 파일
| 파일 | 내용 |
|---|---|
| `next_gen.py` | 유한체 2^61-1 위 `share`/`reconstruct`/`private_sum`, `beaver_triple`/`mpc_multiply`, 5장 MODP 그룹 위의 `psi`, `Paillier`, 정수 위 장난감 FHE `ToyFHE`(DGHV, 덧셈=XOR, 곱셈=AND), "x³ + x + 5 = 35의 해 x를 안다"에 대한 `witness`·`r1cs_satisfied`·`qap_polys`·`qap_prove`·`qap_check_at_random_point`. |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_private_sum_of_salaries` | 각자 연봉을 공개하지 않고 합계만 계산. |
| `test_single_share_reveals_nothing` | 조각 일부는 어떤 값의 분할로도 맞출 수 있어 정보가 없다. |
| `test_beaver_multiplication` | 비밀 분산된 두 값의 곱 계산. |
| `test_psi` | 두 이메일 집합의 교집합만 알아낸다. |
| `test_paillier_homomorphic_addition` | 표를 복호화하지 않고 암호문끼리 더해 집계, 상수 곱도 가능. |
| `test_paillier_is_probabilistic` | 같은 평문도 매번 다른 암호문. |
| `test_toy_fhe_evaluates_and_or_xor` | 암호문 덧셈·곱셈으로 XOR·AND 계산. |
| `test_toy_fhe_noise_grows_until_failure` | **한계 시연**: 곱셈마다 잡음이 제곱으로 커져 몇 번 만에 복호화가 깨진다. |
| `test_r1cs_and_qap_for_valid_witness` | x=3 witness가 R1CS를 만족하고 QAP 나눗셈·무작위 점 검사를 통과. |
| `test_qap_rejects_wrong_witness` | 중간값을 속인 witness는 나눗셈이 안 되어 검사 실패. |

## 실행
```bash
pytest part2/ch15_next_gen_crypto -v
```
