import Foundation

/// Minimal, zero-dependency unsigned big integer for Diffie-Hellman modular exponentiation.
///
/// Stored as little-endian base-2^32 limbs with no trailing zero limbs.
public struct BigUInt: Sendable, Equatable, Comparable, Hashable {
    /// Little-endian 32-bit limbs (`limbs[0]` is least significant). Empty represents `0`.
    internal var limbs: [UInt32]

    public static let zero = BigUInt(limbs: [])
    public static let one = BigUInt(limbs: [1])

    internal init(limbs: [UInt32]) {
        self.limbs = limbs
        normalize()
    }

    public init(_ value: UInt64) {
        if value == 0 {
            self.limbs = []
        } else if value <= UInt32.max {
            self.limbs = [UInt32(value)]
        } else {
            self.limbs = [UInt32(truncatingIfNeeded: value), UInt32(value >> 32)]
        }
    }

    /// Initializes from an unsigned big-endian byte sequence.
    public init(bigEndianData data: Data) {
        let bytes = Array(data)
        guard let firstNonZero = bytes.firstIndex(where: { $0 != 0 }) else {
            self.limbs = []
            return
        }
        let significant = bytes[firstNonZero...]
        let limbCount = (significant.count + 3) / 4
        var result = [UInt32]()
        result.reserveCapacity(limbCount)

        var idx = bytes.endIndex
        while idx > firstNonZero {
            let chunkStart = max(firstNonZero, idx - 4)
            var limb: UInt32 = 0
            for i in chunkStart..<idx {
                limb = (limb << 8) | UInt32(bytes[i])
            }
            result.append(limb)
            idx = chunkStart
        }
        self.limbs = result
        normalize()
    }

    /// Serializes as big-endian unsigned bytes, left-padded with `0x00` to `paddedLength` if provided.
    public func bigEndianData(paddedLength: Int? = nil) -> Data {
        var bytes: [UInt8] = []
        if !limbs.isEmpty {
            bytes.reserveCapacity(limbs.count * 4)
            let top = limbs[limbs.count - 1]
            let topBytes: [UInt8] = [
                UInt8((top >> 24) & 0xFF),
                UInt8((top >> 16) & 0xFF),
                UInt8((top >> 8) & 0xFF),
                UInt8(top & 0xFF),
            ]
            if let first = topBytes.firstIndex(where: { $0 != 0 }) {
                bytes.append(contentsOf: topBytes[first...])
            }
            for i in stride(from: limbs.count - 2, through: 0, by: -1) {
                let limb = limbs[i]
                bytes.append(UInt8((limb >> 24) & 0xFF))
                bytes.append(UInt8((limb >> 16) & 0xFF))
                bytes.append(UInt8((limb >> 8) & 0xFF))
                bytes.append(UInt8(limb & 0xFF))
            }
        }

        guard let paddedLength else {
            return Data(bytes.isEmpty ? [0] : bytes)
        }
        if bytes.count >= paddedLength {
            // Keep the least-significant `paddedLength` bytes if already exact or larger.
            return Data(bytes.suffix(paddedLength))
        }
        var padded = [UInt8](repeating: 0, count: paddedLength - bytes.count)
        padded.append(contentsOf: bytes)
        return Data(padded)
    }

    public var isZero: Bool { limbs.isEmpty }

    public var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    internal mutating func normalize() {
        while let last = limbs.last, last == 0 {
            limbs.removeLast()
        }
    }

    public static func < (lhs: BigUInt, rhs: BigUInt) -> Bool {
        if lhs.limbs.count != rhs.limbs.count {
            return lhs.limbs.count < rhs.limbs.count
        }
        for i in stride(from: lhs.limbs.count - 1, through: 0, by: -1) {
            if lhs.limbs[i] != rhs.limbs[i] {
                return lhs.limbs[i] < rhs.limbs[i]
            }
        }
        return false
    }

    public static func + (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        let count = max(lhs.limbs.count, rhs.limbs.count)
        var result = [UInt32](repeating: 0, count: count)
        var carry: UInt64 = 0
        for i in 0..<count {
            let a = i < lhs.limbs.count ? UInt64(lhs.limbs[i]) : 0
            let b = i < rhs.limbs.count ? UInt64(rhs.limbs[i]) : 0
            let sum = a + b + carry
            result[i] = UInt32(truncatingIfNeeded: sum)
            carry = sum >> 32
        }
        if carry != 0 {
            result.append(UInt32(carry))
        }
        return BigUInt(limbs: result)
    }

    /// Assumes `lhs >= rhs`.
    public static func - (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        precondition(lhs >= rhs, "BigUInt underflow")
        var result = lhs.limbs
        var borrow: Int64 = 0
        for i in 0..<result.count {
            let a = Int64(result[i])
            let b = i < rhs.limbs.count ? Int64(rhs.limbs[i]) : 0
            var diff = a - b - borrow
            if diff < 0 {
                diff += 1 << 32
                borrow = 1
            } else {
                borrow = 0
            }
            result[i] = UInt32(diff)
        }
        return BigUInt(limbs: result)
    }

    public static func * (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        guard !lhs.isZero, !rhs.isZero else { return .zero }
        var result = [UInt32](repeating: 0, count: lhs.limbs.count + rhs.limbs.count)
        for i in 0..<lhs.limbs.count {
            let a = UInt64(lhs.limbs[i])
            if a == 0 { continue }
            var carry: UInt64 = 0
            for j in 0..<rhs.limbs.count {
                let prod = a * UInt64(rhs.limbs[j]) + UInt64(result[i + j]) + carry
                result[i + j] = UInt32(truncatingIfNeeded: prod)
                carry = prod >> 32
            }
            if carry != 0 {
                result[i + rhs.limbs.count] &+= UInt32(carry)
            }
        }
        return BigUInt(limbs: result)
    }

    internal func shiftedLeft(bits: Int) -> BigUInt {
        guard !isZero, bits > 0 else { return self }
        let wordShift = bits / 32
        let bitShift = bits % 32
        if bitShift == 0 {
            return BigUInt(limbs: [UInt32](repeating: 0, count: wordShift) + limbs)
        }
        var result = [UInt32](repeating: 0, count: wordShift + limbs.count + 1)
        var carry: UInt32 = 0
        let invShift = 32 - bitShift
        for i in 0..<limbs.count {
            let w = limbs[i]
            result[i + wordShift] = (w << bitShift) | carry
            carry = w >> invShift
        }
        result[wordShift + limbs.count] = carry
        return BigUInt(limbs: result)
    }

    internal func shiftedRight(bits: Int) -> BigUInt {
        guard !isZero, bits > 0 else { return self }
        let wordShift = bits / 32
        let bitShift = bits % 32
        guard wordShift < limbs.count else { return .zero }
        if bitShift == 0 {
            return BigUInt(limbs: Array(limbs[wordShift...]))
        }
        let newCount = limbs.count - wordShift
        var result = [UInt32](repeating: 0, count: newCount)
        let invShift = 32 - bitShift
        for i in 0..<newCount {
            let low = limbs[i + wordShift] >> bitShift
            let high = (i + wordShift + 1 < limbs.count) ? (limbs[i + wordShift + 1] << invShift) : 0
            result[i] = low | high
        }
        return BigUInt(limbs: result)
    }

    /// Computes `(quotient, remainder)` using Knuth's Algorithm D in base 2^32.
    public func quotientAndRemainder(dividingBy divisor: BigUInt) -> (quotient: BigUInt, remainder: BigUInt) {
        precondition(!divisor.isZero, "Division by zero")
        if self < divisor {
            return (.zero, self)
        }
        if divisor.limbs.count == 1 {
            let d = UInt64(divisor.limbs[0])
            var q = [UInt32](repeating: 0, count: limbs.count)
            var rem: UInt64 = 0
            for i in stride(from: limbs.count - 1, through: 0, by: -1) {
                let cur = (rem << 32) | UInt64(limbs[i])
                q[i] = UInt32(cur / d)
                rem = cur % d
            }
            return (BigUInt(limbs: q), BigUInt(rem))
        }

        // Normalize so that the most-significant bit of divisor's top limb is 1.
        let n = divisor.limbs.count
        let m = limbs.count - n
        let shift = divisor.limbs[n - 1].leadingZeroBitCount

        let vn = divisor.shiftedLeft(bits: shift).limbs
        var un = self.shiftedLeft(bits: shift).limbs
        if un.count == limbs.count {
            un.append(0)
        } else {
            while un.count <= m + n {
                un.append(0)
            }
        }

        let base: UInt64 = 1 << 32
        let vTop = UInt64(vn[n - 1])
        let vNext = UInt64(vn[n - 2])
        var q = [UInt32](repeating: 0, count: m + 1)

        for j in stride(from: m, through: 0, by: -1) {
            let u2 = UInt64(un[j + n])
            let u1 = UInt64(un[j + n - 1])
            let u0 = UInt64(un[j + n - 2])

            let dividend = (u2 << 32) | u1
            var qhat: UInt64
            var rhat: UInt64
            if u2 >= vTop {
                qhat = base - 1
                rhat = u1 + vTop
            } else {
                qhat = dividend / vTop
                rhat = dividend % vTop
            }

            while qhat == base || (rhat < base && qhat * vNext > (rhat << 32) + u0) {
                qhat -= 1
                rhat += vTop
                if rhat >= base { break }
            }

            // Multiply and subtract: un[j...(j+n)] -= qhat * vn[0..<n]
            var borrow: Int64 = 0
            var k: UInt64 = 0
            for i in 0..<n {
                let p = qhat * UInt64(vn[i]) + k
                k = p >> 32
                let pLow = Int64(p & 0xFFFF_FFFF)
                let diff = Int64(un[j + i]) - pLow - borrow
                if diff < 0 {
                    un[j + i] = UInt32(diff + Int64(base))
                    borrow = 1
                } else {
                    un[j + i] = UInt32(diff)
                    borrow = 0
                }
            }
            let topDiff = Int64(un[j + n]) - Int64(k) - borrow
            if topDiff < 0 {
                // qhat was 1 too large; add back vn once.
                qhat -= 1
                var carry: UInt64 = 0
                for i in 0..<n {
                    let sum = UInt64(un[j + i]) + UInt64(vn[i]) + carry
                    un[j + i] = UInt32(truncatingIfNeeded: sum)
                    carry = sum >> 32
                }
                un[j + n] = UInt32(truncatingIfNeeded: topDiff + Int64(carry))
            } else {
                un[j + n] = UInt32(topDiff)
            }

            q[j] = UInt32(qhat)
        }

        let remainder = BigUInt(limbs: Array(un[0..<n])).shiftedRight(bits: shift)
        return (BigUInt(limbs: q), remainder)
    }

    public static func % (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        lhs.quotientAndRemainder(dividingBy: rhs).remainder
    }

    /// Computes `(self ^ exponent) mod modulus`.
    ///
    /// Uses 64-bit Montgomery multiplication (CIOS) for odd moduli (including all cryptographic DH primes)
    /// so 4096-bit modular exponentiation finishes in milliseconds even in unoptimized Debug builds.
    public func modExp(exponent: BigUInt, modulus: BigUInt) -> BigUInt {
        precondition(!modulus.isZero, "Modulus must be non-zero")
        if modulus == .one { return .zero }
        if exponent.isZero { return .one }
        if self.isZero { return .zero }

        if let lowestLimb = modulus.limbs.first, (lowestLimb & 1) == 1 {
            return modExpMontgomery(exponent: exponent, modulus: modulus)
        }

        var result = BigUInt.one
        var base = self % modulus
        let bits = exponent.bitWidth
        for bitIndex in 0..<bits {
            let limbIndex = bitIndex / 32
            let bitOffset = bitIndex % 32
            if ((exponent.limbs[limbIndex] >> bitOffset) & 1) != 0 {
                result = (result * base) % modulus
            }
            if bitIndex + 1 < bits {
                base = (base * base) % modulus
            }
        }
        return result
    }

    // MARK: - 64-bit Montgomery Modular Exponentiation (CIOS)

    private func toWords64(count n: Int) -> [UInt64] {
        var words = [UInt64](repeating: 0, count: n)
        let limbCount = limbs.count
        for i in 0..<n {
            let lowIdx = i * 2
            let highIdx = lowIdx + 1
            let lo = lowIdx < limbCount ? UInt64(limbs[lowIdx]) : 0
            let hi = highIdx < limbCount ? UInt64(limbs[highIdx]) : 0
            words[i] = lo | (hi << 32)
        }
        return words
    }

    private static func fromWords64(_ words: [UInt64]) -> BigUInt {
        var limbs = [UInt32]()
        limbs.reserveCapacity(words.count * 2)
        for w in words {
            limbs.append(UInt32(truncatingIfNeeded: w))
            limbs.append(UInt32(truncatingIfNeeded: w >> 32))
        }
        return BigUInt(limbs: limbs)
    }

    /// Precomputed 64-bit Montgomery context for an odd modulus so multiple exponentiations
    /// sharing the same prime (such as Apple DH `g^a mod p` and `B^a mod p`) reuse `nPrime`,
    /// `R mod m`, and `R^2 mod m`.
    internal struct MontgomeryContext: Sendable {
        let modulus: BigUInt
        let n: Int
        let m: [UInt64]
        let nPrime: UInt64
        let rWords: [UInt64]
        let r2Words: [UInt64]

        init?(modulus: BigUInt) {
            guard let lowestLimb = modulus.limbs.first, (lowestLimb & 1) == 1, modulus > .one else {
                return nil
            }
            let n = (modulus.limbs.count + 1) / 2
            let m = modulus.toWords64(count: n)

            // Compute nPrime = -m[0]^{-1} mod 2^64 via Newton-Raphson (6 iterations for 64 bits).
            let m0 = m[0]
            var inv: UInt64 = 1
            for _ in 0..<6 {
                inv = inv &* (2 &- m0 &* inv)
            }
            let nPrime: UInt64 = 0 &- inv

            let rModM = BigUInt.one.shiftedLeft(bits: n * 64) % modulus
            let r2ModM = (rModM * rModM) % modulus

            self.modulus = modulus
            self.n = n
            self.m = m
            self.nPrime = nPrime
            self.rWords = rModM.toWords64(count: n)
            self.r2Words = r2ModM.toWords64(count: n)
        }

        /// Computes `(base ^ exponent) mod modulus` using a 4-bit fixed-window Montgomery ladder.
        func modExp(base: BigUInt, exponent: BigUInt) -> BigUInt {
            if exponent.isZero { return .one }
            if base.isZero { return .zero }

            let baseReduced = base >= modulus ? (base % modulus) : base
            if baseReduced.isZero { return .zero }

            let baseWords = baseReduced.toWords64(count: n)
            var baseMont = [UInt64](repeating: 0, count: n)
            var next = [UInt64](repeating: 0, count: n)
            var scratch = [UInt64](repeating: 0, count: n + 2)

            BigUInt.montgomeryMultiply(
                a: baseWords,
                b: r2Words,
                m: m,
                nPrime: nPrime,
                scratch: &scratch,
                out: &baseMont
            )

            // Precompute table[k] = base^k * R mod m for k = 1...15 (4-bit window).
            let bits = exponent.bitWidth
            var acc = rWords

            if bits <= 16 {
                for bitIndex in 0..<bits {
                    let limbIndex = bitIndex / 32
                    let bitOffset = bitIndex % 32
                    if ((exponent.limbs[limbIndex] >> bitOffset) & 1) != 0 {
                        BigUInt.montgomeryMultiply(
                            a: acc,
                            b: baseMont,
                            m: m,
                            nPrime: nPrime,
                            scratch: &scratch,
                            out: &next
                        )
                        swap(&acc, &next)
                    }
                    if bitIndex + 1 < bits {
                        BigUInt.montgomeryMultiply(
                            a: baseMont,
                            b: baseMont,
                            m: m,
                            nPrime: nPrime,
                            scratch: &scratch,
                            out: &next
                        )
                        swap(&baseMont, &next)
                    }
                }
            } else {
                var table = [[UInt64]](repeating: [], count: 16)
                table[0] = rWords
                table[1] = baseMont
                for k in 2..<16 {
                    var entry = [UInt64](repeating: 0, count: n)
                    BigUInt.montgomeryMultiply(
                        a: table[k - 1],
                        b: baseMont,
                        m: m,
                        nPrime: nPrime,
                        scratch: &scratch,
                        out: &entry
                    )
                    table[k] = entry
                }

                let nibbleCount = (bits + 3) / 4
                var started = false
                for nibbleIndex in stride(from: nibbleCount - 1, through: 0, by: -1) {
                    let limbIndex = nibbleIndex / 8
                    let bitShift = (nibbleIndex % 8) * 4
                    let nibble = Int((exponent.limbs[limbIndex] >> bitShift) & 0xF)

                    if started {
                        for _ in 0..<4 {
                            BigUInt.montgomeryMultiply(
                                a: acc,
                                b: acc,
                                m: m,
                                nPrime: nPrime,
                                scratch: &scratch,
                                out: &next
                            )
                            swap(&acc, &next)
                        }
                        if nibble != 0 {
                            BigUInt.montgomeryMultiply(
                                a: acc,
                                b: table[nibble],
                                m: m,
                                nPrime: nPrime,
                                scratch: &scratch,
                                out: &next
                            )
                            swap(&acc, &next)
                        }
                    } else if nibble != 0 {
                        acc = table[nibble]
                        started = true
                    }
                }
            }

            // Convert out of Montgomery form: result = acc * 1 * R^{-1} mod m.
            var oneWords = [UInt64](repeating: 0, count: n)
            oneWords[0] = 1
            BigUInt.montgomeryMultiply(
                a: acc,
                b: oneWords,
                m: m,
                nPrime: nPrime,
                scratch: &scratch,
                out: &next
            )
            return BigUInt.fromWords64(next)
        }
    }

    private func modExpMontgomery(exponent: BigUInt, modulus: BigUInt) -> BigUInt {
        guard let context = MontgomeryContext(modulus: modulus) else {
            return .zero
        }
        return context.modExp(base: self, exponent: exponent)
    }

    /// Computes `out = a * b * R^{-1} mod m` using Coarsely Integrated Operand Scanning (CIOS).
    /// `a`, `b`, `m`, and `out` all have `n` little-endian 64-bit limbs; `scratch` has `n + 2` limbs.
    private static func montgomeryMultiply(
        a: [UInt64],
        b: [UInt64],
        m: [UInt64],
        nPrime: UInt64,
        scratch: inout [UInt64],
        out: inout [UInt64]
    ) {
        let n = m.count
        a.withUnsafeBufferPointer { aBuf in
            b.withUnsafeBufferPointer { bBuf in
                m.withUnsafeBufferPointer { mBuf in
                    scratch.withUnsafeMutableBufferPointer { tBuf in
                        out.withUnsafeMutableBufferPointer { outBuf in
                            guard let aPtr = aBuf.baseAddress,
                                  let bPtr = bBuf.baseAddress,
                                  let mPtr = mBuf.baseAddress,
                                  let tPtr = tBuf.baseAddress,
                                  let outPtr = outBuf.baseAddress else { return }

                            for idx in 0..<(n + 2) {
                                tPtr[idx] = 0
                            }

                            for i in 0..<n {
                                let ai = aPtr[i]
                                var carry: UInt64 = 0
                                for j in 0..<n {
                                    let (hi, lo) = ai.multipliedFullWidth(by: bPtr[j])
                                    let (s1, c1) = tPtr[j].addingReportingOverflow(lo)
                                    let (s2, c2) = s1.addingReportingOverflow(carry)
                                    tPtr[j] = s2
                                    carry = hi &+ (c1 ? 1 : 0) &+ (c2 ? 1 : 0)
                                }
                                let (sTop, cTop) = tPtr[n].addingReportingOverflow(carry)
                                tPtr[n] = sTop
                                tPtr[n + 1] = cTop ? 1 : 0

                                let u = tPtr[0] &* nPrime
                                let (hi0, lo0) = u.multipliedFullWidth(by: mPtr[0])
                                let (_, c0) = tPtr[0].addingReportingOverflow(lo0)
                                carry = hi0 &+ (c0 ? 1 : 0)
                                for j in 1..<n {
                                    let (hi, lo) = u.multipliedFullWidth(by: mPtr[j])
                                    let (s1, c1) = tPtr[j].addingReportingOverflow(lo)
                                    let (s2, c2) = s1.addingReportingOverflow(carry)
                                    tPtr[j - 1] = s2
                                    carry = hi &+ (c1 ? 1 : 0) &+ (c2 ? 1 : 0)
                                }
                                let (sn, cn) = tPtr[n].addingReportingOverflow(carry)
                                tPtr[n - 1] = sn
                                tPtr[n] = tPtr[n + 1] &+ (cn ? 1 : 0)
                                tPtr[n + 1] = 0
                            }

                            var needsSubtract = tPtr[n] != 0
                            if !needsSubtract {
                                var idx = n - 1
                                while idx >= 0 {
                                    if tPtr[idx] != mPtr[idx] {
                                        needsSubtract = tPtr[idx] > mPtr[idx]
                                        break
                                    }
                                    if idx == 0 {
                                        needsSubtract = true
                                        break
                                    }
                                    idx -= 1
                                }
                            }

                            if needsSubtract {
                                var borrow: UInt64 = 0
                                for i in 0..<n {
                                    let (d1, b1) = tPtr[i].subtractingReportingOverflow(mPtr[i])
                                    let (d2, b2) = d1.subtractingReportingOverflow(borrow)
                                    outPtr[i] = d2
                                    borrow = (b1 ? 1 : 0) &+ (b2 ? 1 : 0)
                                }
                            } else {
                                for i in 0..<n {
                                    outPtr[i] = tPtr[i]
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
