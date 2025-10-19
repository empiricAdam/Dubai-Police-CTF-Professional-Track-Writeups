from Crypto.Util.number import long_to_bytes
from sympy import continued_fraction_convergents, continued_fraction_iterator, Rational
import gmpy2

# Values from remote instance (7f2ec8381e480788.chal.ctf.ae)
N = 16549229505079117577121121724165303074325622251078029437302357071446058510582038133376509766640174274210200032082685409342239176161135679289960317767357272471693778932460043865706717548023573650167677455831108487945178553128330768627987035031517670623701633517704714609617887774711470412891411094632416787879341033795767805581077139086993101035510482142274728792630811740091375576297090950768747454572113135323690044739757242158696707089479609241067649188726107448334726049042478282222285778062212166790398324972738986290314197198334628148381875692511618045938879151033164092927279815717883966707753329761824911746091
e = 1784507864955844006791133064327085608598645611461375553180780164099181928451532301885319097246288032590745282965547644984118047139958453478391636223288506258209088421639460417733043452298230828183647325305525727803240344638684075030215508856852650533907716144448978554627482912251577464941507876169203383181590746438789027535827342997370330765490598048601044888732249217186492889654387632296904844062166886719534496174830362272957397794571496055915052823441652517410548311747610068780147852740354812259920968821796031454480831382226236942644410114018065523731404342914000614081499452138532306648269377034371260180609
c = 1998609359407497698384160488293624263109555091941565936938067889785373940067181533780624537418947467118771004141723914450087466892080327366566513345399087930396608026122204980665275666823683107798974983941255002040940425497819661739808260583775188195705744135925747028923530233148994939694337913788902439558739104074347503919675063378227591511761097124842521585988194434357394148725662889509586898384082459282962778426459816666037826648703530759861150767117669149725790305303332619322447902725923343881270432343542514153135197336641229227984030976686236890521160012363722473216713210954002772056685868336155335939766

def wiener_attack(e, N):
    """Wiener's attack using continued fractions"""
    cf = continued_fraction_iterator(Rational(e, N))
    convergents = continued_fraction_convergents(cf)

    for conv in convergents:
        k = conv.p
        d = conv.q

        if k == 0:
            continue

        # Check if this d works
        phi_candidate = (e * d - 1) // k

        # Solve for p and q using phi
        # N = p*q, phi = (p-1)(q-1) = N - (p+q) + 1
        # So p+q = N - phi + 1
        s = N - phi_candidate + 1

        # p and q are roots of x^2 - s*x + N = 0
        discriminant = s*s - 4*N

        if discriminant > 0:
            sqrt_disc = gmpy2.isqrt(discriminant)
            if sqrt_disc * sqrt_disc == discriminant:
                p = (s + sqrt_disc) // 2
                q = (s - sqrt_disc) // 2

                if p * q == N:
                    print(f"\n[*] Testing convergent with k={k}, d={d}")
                    print(f"[+] Found factors! p = {p}, q = {q}")

                    phi = (p - 1) * (q - 1)

                    # Try the d from convergent
                    for offset in range(10):
                        d_test = d + offset * phi
                        m = pow(c, d_test, N)
                        flag = long_to_bytes(m)

                        # Check if it looks like a flag
                        if b'flag{' in flag or b'FLAG{' in flag or b'DCTF{' in flag:
                            print(f"\n[+] FOUND FLAG with d offset {offset}!")
                            print(f"Flag: {flag.decode()}")
                            return True

                        # Check if it's printable ASCII/UTF-8
                        try:
                            decoded = flag.decode('utf-8')
                            if all(32 <= ord(c) < 127 or c in '\n\r\t' for c in decoded):
                                print(f"\n[+] Readable output with d offset {offset}:")
                                print(f"Text: {decoded}")
                                print(f"Hex: {flag.hex()}")
                        except:
                            # Try as hex
                            if offset == 0:
                                print(f"[*] Offset 0 hex: {flag.hex()}")

    return False

print("[*] Attempting Wiener's attack...")
if not wiener_attack(e, N):
    print("[-] Wiener's attack failed. Trying alternative approaches...")
