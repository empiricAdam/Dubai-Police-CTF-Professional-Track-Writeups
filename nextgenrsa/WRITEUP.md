# NextGen RSA - CTF Challenge Write-up

**Challenge Name:** NextGen RSA
**Category:** Cryptography
**Competition:** Dubai Police Department CTF - Qualifier Round
**Difficulty:** Medium
**Flag:** `flag{3c10d1761980c512}`

---

## Challenge Description

We're provided with a Python script (`challenge.py`) that implements a custom RSA encryption scheme and connection details to a remote instance that gives us encrypted flag values.

---

## Challenge Analysis

### Vulnerability Overview

The challenge implements RSA with a critical weakness in how the private exponent `d` is generated:

```python
while True:
    er = getRandomInteger(nbits // 4)  # 256 bits
    r = getRandomInteger(nbits // 4)   # 256 bits
    if GCD(er, phi) == 1:
        dr = inverse(er, phi)
        d = dr + r                      # KEY VULNERABILITY
        if GCD(d, phi) == 1:
            e = inverse(d, phi)
            break
```

**The Problem:**
- Standard RSA requires `d` to be large (near the size of φ(N))
- Here, `d = dr + r` where `r` is only **256 bits**
- This means `d` might be small enough for **Wiener's Attack**

### Wiener's Attack

Wiener's Attack exploits RSA when the private exponent `d` is small (specifically when `d < N^0.25`).

**The Math:**
1. In RSA: `e·d ≡ 1 (mod φ(N))`
2. This means: `e·d = 1 + k·φ(N)` for some integer k
3. Rearranging: `e/N ≈ k/d` (since φ(N) ≈ N)
4. We can find k/d as a convergent in the continued fraction expansion of e/N
5. Once we have k and d, we can recover φ(N) = (e·d - 1) / k
6. From φ(N) and N, we can factor N into p and q

---

## Solution Steps

### Step 1: Connect to Remote Instance

The challenge provides a remote instance at `7f2ec8381e480788.chal.ctf.ae` that generates fresh N, e, c values:

```bash
curl --http0.9 https://7f2ec8381e480788.chal.ctf.ae
```

**Retrieved Values:**
```python
N = 16549229505079117577121121724165303074325622251078029437302357071446058510582038133376509766640174274210200032082685409342239176161135679289960317767357272471693778932460043865706717548023573650167677455831108487945178553128330768627987035031517670623701633517704714609617887774711470412891411094632416787879341033795767805581077139086993101035510482142274728792630811740091375576297090950768747454572113135323690044739757242158696707089479609241067649188726107448334726049042478282222285778062212166790398324972738986290314197198334628148381875692511618045938879151033164092927279815717883966707753329761824911746091
e = 1784507864955844006791133064327085608598645611461375553180780164099181928451532301885319097246288032590745282965547644984118047139958453478391636223288506258209088421639460417733043452298230828183647325305525727803240344638684075030215508856852650533907716144448978554627482912251577464941507876169203383181590746438789027535827342997370330765490598048601044888732249217186492889654387632296904844062166886719534496174830362272957397794571496055915052823441652517410548311747610068780147852740354812259920968821796031454480831382226236942644410114018065523731404342914000614081499452138532306648269377034371260180609
c = 1998609359407497698384160488293624263109555091941565936938067889785373940067181533780624537418947467118771004141723914450087466892080327366566513345399087930396608026122204980665275666823683107798974983941255002040940425497819661739808260583775188195705744135925747028923530233148994939694337913788902439558739104074347503919675063378227591511761097124842521585988194434357394148725662889509586898384082459282962778426459816666037826648703530759861150767117669149725790305303332619322447902725923343881270432343542514153135197336641229227984030976686236890521160012363722473216713210954002772056685868336155335939766
```

### Step 2: Implement Wiener's Attack

We implemented the attack using continued fractions:

```python
from sympy import continued_fraction_convergents, continued_fraction_iterator, Rational
import gmpy2

def wiener_attack(e, N):
    cf = continued_fraction_iterator(Rational(e, N))
    convergents = continued_fraction_convergents(cf)

    for conv in convergents:
        k = conv.p
        d = conv.q

        if k == 0:
            continue

        # Recover phi from k and d
        phi_candidate = (e * d - 1) // k

        # Factor N using phi
        # N = p*q and phi = (p-1)(q-1) = N - (p+q) + 1
        # Therefore: p + q = N - phi + 1
        s = N - phi_candidate + 1

        # p and q are roots of: x^2 - s*x + N = 0
        discriminant = s*s - 4*N

        if discriminant > 0:
            sqrt_disc = gmpy2.isqrt(discriminant)
            if sqrt_disc * sqrt_disc == discriminant:
                p = (s + sqrt_disc) // 2
                q = (s - sqrt_disc) // 2

                if p * q == N:
                    return p, q, phi_candidate

    return None, None, None
```

**Result:**
```
Found factors!
p = 153978986256502622534554999389482068744715485982297432384077850434307924099176080359077993173224418503498352840417764908787150459723374340146752856717466391651093478194560697858093644681819141609402670835454794145683668398833304977485998221673630995700746007396427447022963200333745587576386508688335467736911
q = 107477194826513114208085517575339475823829390554851412161512749787159355074134737454073354505506231967091418561406453631888648210232069584023028453825483601676170112946031119760229931127658794438507542056510710940850981963286205685350949809047187685972177882268523492978750966337273498223410584119409710753381
```

### Step 3: Critical Fix - Compute Proper Private Key

**Initial Mistake:**
We initially tried using the `d` value from the convergent directly to decrypt, which produced binary garbage.

**The Fix:**
After obtaining the factors p and q, we must compute the **proper** private exponent:

```python
from Crypto.Util.number import inverse, long_to_bytes

# Compute phi from factors
phi = (p - 1) * (q - 1)

# Compute the CORRECT private exponent
d = inverse(e, phi)  # This is the key!

# Decrypt
m = pow(c, d, N)
flag = long_to_bytes(m)
print(flag.decode())  # flag{3c10d1761980c512}
```

**Why this works:**
- Wiener's attack gives us the factors (p, q)
- The convergent's d value is related but not the actual decryption key
- We need `d` such that `e·d ≡ 1 (mod φ(N))`
- This is computed as `d = e^(-1) mod φ(N)`

---

## What Went Wrong Initially

The original `solve.py` script attempted to use the convergent's `d` value directly for decryption, trying various offsets. This approach **does not work** because:

1. The convergent gives us `k/d` where `e·d ≡ 1 (mod φ(N))`
2. However, the `d` from the convergent is **not** the actual RSA private exponent
3. We must use the convergent to **factor N into p and q** first
4. Then compute the proper `d = inverse(e, φ(N))` where `φ(N) = (p-1)(q-1)`

**Running the original solve.py will fail** with "Wiener's attack failed" because it never computes the correct decryption key.

## Complete Working Solution Script

**Note:** Use `solve_working.py` for the actual working solution.

```python
from Crypto.Util.number import long_to_bytes, inverse
from sympy import continued_fraction_convergents, continued_fraction_iterator, Rational
import gmpy2

# Values from remote instance
N = 16549229505079117577121121724165303074325622251078029437302357071446058510582038133376509766640174274210200032082685409342239176161135679289960317767357272471693778932460043865706717548023573650167677455831108487945178553128330768627987035031517670623701633517704714609617887774711470412891411094632416787879341033795767805581077139086993101035510482142274728792630811740091375576297090950768747454572113135323690044739757242158696707089479609241067649188726107448334726049042478282222285778062212166790398324972738986290314197198334628148381875692511618045938879151033164092927279815717883966707753329761824911746091
e = 1784507864955844006791133064327085608598645611461375553180780164099181928451532301885319097246288032590745282965547644984118047139958453478391636223288506258209088421639460417733043452298230828183647325305525727803240344638684075030215508856852650533907716144448978554627482912251577464941507876169203383181590746438789027535827342997370330765490598048601044888732249217186492889654387632296904844062166886719534496174830362272957397794571496055915052823441652517410548311747610068780147852740354812259920968821796031454480831382226236942644410114018065523731404342914000614081499452138532306648269377034371260180609
c = 1998609359407497698384160488293624263109555091941565936938067889785373940067181533780624537418947467118771004141723914450087466892080327366566513345399087930396608026122204980665275666823683107798974983941255002040940425497819661739808260583775188195705744135925747028923530233148994939694337913788902439558739104074347503919675063378227591511761097124842521585988194434357394148725662889509586898384082459282962778426459816666037826648703530759861150767117669149725790305303332619322447902725923343881270432343542514153135197336641229227984030976686236890521160012363722473216713210954002772056685868336155335939766

# Wiener's Attack
cf = continued_fraction_iterator(Rational(e, N))
convergents = continued_fraction_convergents(cf)

for conv in convergents:
    k = conv.p
    d_candidate = conv.q

    if k == 0:
        continue

    phi_candidate = (e * d_candidate - 1) // k
    s = N - phi_candidate + 1
    discriminant = s*s - 4*N

    if discriminant > 0:
        sqrt_disc = gmpy2.isqrt(discriminant)
        if sqrt_disc * sqrt_disc == discriminant:
            p = (s + sqrt_disc) // 2
            q = (s - sqrt_disc) // 2

            if p * q == N:
                # Found the factors!
                phi = (p - 1) * (q - 1)

                # Compute proper d
                d = inverse(e, phi)

                # Decrypt
                m = pow(c, d, N)
                flag = long_to_bytes(m)

                print(f"Flag: {flag.decode()}")
                break
```

---

## Key Takeaways

1. **Custom RSA implementations are dangerous** - Even small deviations from standard RSA can introduce critical vulnerabilities

2. **Wiener's Attack is powerful** - When `d` is small (< N^0.25), continued fractions can efficiently recover the private key

3. **Understanding the math is crucial** - The convergent gives us factors, but we still need to compute the proper decryption exponent using modular inverse

4. **Always verify output** - Binary garbage output indicated we were using the wrong d value

---

## Timeline

- **Initial approach:** Implemented Wiener's attack and found factors ✓
- **First attempt:** Used convergent's d value → Binary garbage ✗
- **Key insight:** Must compute `d = inverse(e, phi)` from factors
- **Second attempt:** Used proper d value → Got the flag! ✓

**Flag:** `flag{3c10d1761980c512}`

---

**Tools Used:**
- Python 3
- PyCryptodome (`Crypto.Util.number`)
- SymPy (continued fractions)
- gmpy2 (integer square root)
- curl (remote connection)

**References:**
- Wiener's Attack: https://en.wikipedia.org/wiki/Wiener%27s_attack
- Continued Fractions in Cryptanalysis
- RSA Cryptosystem fundamentals
