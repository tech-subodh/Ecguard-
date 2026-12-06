// ============================================================================
// ecguard.cpp — Self-Contained Android NDK Anti-Tamper Native Library
// Target JNI  : com.emotionalcreator.mod.guard.UrlGuard.verifyDex()
// Target Entry: classes3.dex (streaming ZIP + zlib + FIPS 180-4 SHA-256)
// Dependencies: Standard Android NDK headers + libz (-lz) only
// ============================================================================

#include <jni.h>
#include <zlib.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/types.h>

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

namespace ecguard {

// ----------------------------------------------------------------------------
// 1. Immediate Termination & Memory Hygiene
// ----------------------------------------------------------------------------

[[noreturn]] static void terminateProcess() {
    kill(getpid(), SIGKILL);
    _exit(1);
    __builtin_unreachable();
}

static void secureZero(void* ptr, size_t len) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len-- > 0) {
        *p++ = 0;
    }
}

// ----------------------------------------------------------------------------
// 2. XOR-Obfuscated Strings & Expected SHA-256 Digest
//    Plaintext paths and hash bytes never appear in .rodata or strings output.
//    volatile key derivation prevents compiler constant-folding under -O2/-O3.
// ----------------------------------------------------------------------------

static const uint8_t kEncProcMaps[] = { 0x44, 0x0e, 0xe3, 0xcb, 0xd4, 0xe5, 0xae, 0x95, 0x6f, 0x70, 0x06, 0x51, 0x2e, 0x12, 0x06 };
static const uint8_t kEncProcCmdline[] = { 0x68, 0x2e, 0x07, 0xe3, 0xc0, 0x95, 0xa2, 0x8d, 0x93, 0x70, 0x02, 0x27, 0x36, 0x16, 0xe5, 0xc9, 0xd9, 0xab };
static const uint8_t kEncTargetDex[] = { 0xf0, 0xde, 0xb0, 0x83, 0x7c, 0x4b, 0x3e, 0x58, 0xb8, 0x84, 0xad, 0x8d, 0x7f };
static const uint8_t kEncBaseApk[] = { 0x1a, 0x22, 0x2a, 0x25, 0x04, 0x42, 0x16, 0xf2, 0xe6 };
static const uint8_t kEncApkExt[] = { 0x5f, 0x1f, 0xfb, 0xf3 };
static const uint8_t kEncDeleted[] = { 0x71, 0x0e, 0x1e, 0xe0, 0xf8, 0xda, 0xda, 0xb4, 0xc8 };
static const uint8_t kEncDataApp[] = { 0x02, 0x22, 0x3e, 0x0c, 0xf0, 0x85, 0xa2, 0xac, 0x85, 0x21 };
static const uint8_t kEncSysPrefix[] = { 0xaa, 0xff, 0xea, 0xe9, 0xd5, 0xcd, 0xc2, 0x99 };
static const uint8_t kEncVendorPrefix[] = { 0x8c, 0xda, 0xd0, 0xd0, 0xa3, 0xbf, 0xab, 0xcd };
static const uint8_t kEncProductPrefix[] = { 0x91, 0xa3, 0x9a, 0x92, 0x76, 0x52, 0x5f, 0x25, 0x49 };
static const uint8_t kEncApexPrefix[] = { 0xe6, 0xb9, 0x97, 0x93, 0x7d, 0x3b };
static const uint8_t kEncSysExtPrefix[] = { 0xf8, 0x81, 0x74, 0x5b, 0x37, 0x3b, 0x14, 0xcb, 0xca, 0xb2, 0x91, 0x2f };
static const uint8_t kEncOdmPrefix[] = { 0xc0, 0x9b, 0x9d, 0x93, 0x2c };

static std::string decodeString(const uint8_t* enc, size_t len, uint8_t key, uint8_t step) {
    std::string out(len, '\0');
    volatile uint8_t k = key;
    volatile uint8_t s = step;
    for (size_t i = 0; i < len; ++i) {
        const uint8_t mask = static_cast<uint8_t>(k + static_cast<uint8_t>(i * s));
        out[i] = static_cast<char>(enc[i] ^ mask);
    }
    return out;
}

static const uint8_t kObfExpectedHash[32] = {
    0x93, 0xc4, 0xf8, 0xe3, 0x4b, 0x80, 0x21, 0xfe,
    0x45, 0x1e, 0x7b, 0x0f, 0x88, 0xf9, 0x61, 0xd5,
    0x1a, 0x7a, 0xc9, 0xea, 0x20, 0x03, 0x07, 0x98,
    0x2e, 0xd8, 0x8b, 0x1e, 0xc3, 0xbe, 0x0c, 0x5c
};



static const uint8_t kHashKey[32] = {
    0x9c, 0x3b, 0xe7, 0x51, 0x2a, 0xd4, 0x6f, 0x83,
    0x1e, 0xa9, 0x45, 0xf2, 0x78, 0x0d, 0xc6, 0xb1,
    0x54, 0x8e, 0x23, 0xd9, 0x67, 0xfa, 0x12, 0x4c,
    0xb8, 0x31, 0xe5, 0x70, 0x9f, 0x06, 0xac, 0x5d
};

static bool verifyDigestConstantTime(const uint8_t computed[32]) {
    volatile uint8_t salt = 0x5a;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < 32; ++i) {
        const uint8_t mask = static_cast<uint8_t>(
            kHashKey[i] ^ salt ^ static_cast<uint8_t>(i * 0x1Du)
        );
        const uint8_t expected = static_cast<uint8_t>(kObfExpectedHash[i] ^ mask);
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(computed[i] ^ expected));
    }
    return diff == 0;
}

// ----------------------------------------------------------------------------
// 3. Lightweight Self-Contained SHA-256 (FIPS 180-4, Zero External Crypto Deps)
// ----------------------------------------------------------------------------

class Sha256 {
public:
    Sha256() { reset(); }

    void reset() {
        state_[0] = 0x6a09e667u;
        state_[1] = 0xbb67ae85u;
        state_[2] = 0x3c6ef372u;
        state_[3] = 0xa54ff53au;
        state_[4] = 0x510e527fu;
        state_[5] = 0x9b05688cu;
        state_[6] = 0x1f83d9abu;
        state_[7] = 0x5be0cd19u;
        totalBytes_ = 0;
        bufferLen_ = 0;
    }

    void update(const uint8_t* data, size_t len) {
        if (len == 0) return;
        totalBytes_ += static_cast<uint64_t>(len);

        size_t offset = 0;
        if (bufferLen_ > 0) {
            const size_t space = 64 - bufferLen_;
            const size_t take = len < space ? len : space;
            std::memcpy(buffer_ + bufferLen_, data, take);
            bufferLen_ += take;
            offset += take;
            if (bufferLen_ == 64) {
                compress(buffer_);
                bufferLen_ = 0;
            }
        }

        while (offset + 64 <= len) {
            compress(data + offset);
            offset += 64;
        }

        if (offset < len) {
            const size_t rem = len - offset;
            std::memcpy(buffer_, data + offset, rem);
            bufferLen_ = rem;
        }
    }

    void finalize(uint8_t out[32]) {
        const uint64_t totalBits = totalBytes_ * 8ULL;

        buffer_[bufferLen_++] = 0x80u;
        if (bufferLen_ > 56) {
            std::memset(buffer_ + bufferLen_, 0, 64 - bufferLen_);
            compress(buffer_);
            bufferLen_ = 0;
        }
        std::memset(buffer_ + bufferLen_, 0, 56 - bufferLen_);

        for (int i = 0; i < 8; ++i) {
            buffer_[56 + i] = static_cast<uint8_t>((totalBits >> (56 - i * 8)) & 0xffu);
        }
        compress(buffer_);

        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>((state_[i] >> 24) & 0xffu);
            out[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16) & 0xffu);
            out[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8) & 0xffu);
            out[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xffu);
        }

        secureZero(buffer_, sizeof(buffer_));
        secureZero(state_, sizeof(state_));
    }

private:
    uint32_t state_[8];
    uint8_t buffer_[64];
    uint64_t totalBytes_;
    size_t bufferLen_;

    static inline uint32_t rotr(uint32_t x, uint32_t n) {
        return (x >> n) | (x << (32u - n));
    }

    void compress(const uint8_t block[64]) {
        static const uint32_t kRound[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };

        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8)  |
                   (static_cast<uint32_t>(block[i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state_[0];
        uint32_t b = state_[1];
        uint32_t c = state_[2];
        uint32_t d = state_[3];
        uint32_t e = state_[4];
        uint32_t f = state_[5];
        uint32_t g = state_[6];
        uint32_t h = state_[7];

        for (int i = 0; i < 64; ++i) {
            const uint32_t ep1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = h + ep1 + ch + kRound[i] + w[i];
            const uint32_t ep0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = ep0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }

        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }
};

// ----------------------------------------------------------------------------
// 4. Little-Endian Readers & POSIX File Helpers (64-bit Offset Safe)
// ----------------------------------------------------------------------------

static inline uint16_t readU16LE(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

static inline uint32_t readU32LE(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint64_t readU64LE(const uint8_t* p) {
    return static_cast<uint64_t>(readU32LE(p)) |
           (static_cast<uint64_t>(readU32LE(p + 4)) << 32);
}

static bool readAtOffset(int fd, uint64_t offset, void* dst, size_t len) {
    if (offset > 0x7FFFFFFFFFFFFFFFULL) {
        return false;
    }
    if (lseek64(fd, static_cast<off64_t>(offset), SEEK_SET) < 0) {
        return false;
    }
    uint8_t* out = static_cast<uint8_t*>(dst);
    size_t total = 0;
    while (total < len) {
        const ssize_t n = read(fd, out + total, len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            return false;
        }
        total += static_cast<size_t>(n);
    }
    return true;
}

static bool readProcFile(const std::string& path, std::string& out, size_t maxBytes) {
    const int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        return false;
    }
    out.clear();
    char buf[8192];
    while (out.size() < maxBytes) {
        const ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return !out.empty();
}

static bool startsWith(const std::string& s, const std::string& prefix) {
    return s.size() >= prefix.size() &&
           s.compare(0, prefix.size(), prefix) == 0;
}

static bool endsWith(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// ----------------------------------------------------------------------------
// 5. Locate Running App APK Path via /proc/self/maps (No Context Required)
//    Cross-references /proc/self/cmdline package name so WebView / system APKs
//    mapped in the same process are never mistaken for the host app's base.apk.
// ----------------------------------------------------------------------------

static std::string readProcessPackageName() {
    const std::string cmdlinePath = decodeString(kEncProcCmdline, sizeof(kEncProcCmdline), 0x47, 0x17);
    std::string raw;
    if (!readProcFile(cmdlinePath, raw, 4096)) {
        return {};
    }
    const size_t nul = raw.find('\0');
    if (nul != std::string::npos) {
        raw.resize(nul);
    }
    const size_t colon = raw.find(':');
    if (colon != std::string::npos) {
        raw.resize(colon);
    }
    return raw;
}

static std::string findApkPath() {
    const std::string mapsPath = decodeString(kEncProcMaps, sizeof(kEncProcMaps), 0x6b, 0x13);
    std::string mapsData;
    if (!readProcFile(mapsPath, mapsData, 16u * 1024u * 1024u)) {
        return {};
    }

    const std::string pkgName = readProcessPackageName();
    const std::string baseApkSuffix = decodeString(kEncBaseApk, sizeof(kEncBaseApk), 0x35, 0x0b);
    const std::string apkExt = decodeString(kEncApkExt, sizeof(kEncApkExt), 0x71, 0x0d);
    const std::string deletedTag = decodeString(kEncDeleted, sizeof(kEncDeleted), 0x59, 0x11);
    const std::string dataApp = decodeString(kEncDataApp, sizeof(kEncDataApp), 0x2d, 0x19);

    const std::string sysPrefixes[6] = {
        decodeString(kEncSysPrefix, sizeof(kEncSysPrefix), 0x85, 0x07),
        decodeString(kEncVendorPrefix, sizeof(kEncVendorPrefix), 0xa3, 0x09),
        decodeString(kEncProductPrefix, sizeof(kEncProductPrefix), 0xbe, 0x15),
        decodeString(kEncApexPrefix, sizeof(kEncApexPrefix), 0xc9, 0x0f),
        decodeString(kEncSysExtPrefix, sizeof(kEncSysExtPrefix), 0xd7, 0x1b),
        decodeString(kEncOdmPrefix, sizeof(kEncOdmPrefix), 0xef, 0x05)
    };

    std::string bestPath;
    int bestScore = -1;

    size_t lineStart = 0;
    while (lineStart < mapsData.size()) {
        size_t lineEnd = mapsData.find('\n', lineStart);
        if (lineEnd == std::string::npos) {
            lineEnd = mapsData.size();
        }

        const size_t slashPos = mapsData.find('/', lineStart);
        if (slashPos != std::string::npos && slashPos < lineEnd) {
            size_t trimmedEnd = lineEnd;
            while (trimmedEnd > slashPos &&
                   (mapsData[trimmedEnd - 1] == '\r' ||
                    mapsData[trimmedEnd - 1] == ' ' ||
                    mapsData[trimmedEnd - 1] == '\t')) {
                --trimmedEnd;
            }

            std::string path = mapsData.substr(slashPos, trimmedEnd - slashPos);
            if (endsWith(path, apkExt) && path.find(deletedTag) == std::string::npos) {
                bool isSystem = false;
                for (const auto& pfx : sysPrefixes) {
                    if (startsWith(path, pfx)) {
                        isSystem = true;
                        break;
                    }
                }

                if (!isSystem) {
                    int score = 0;
                    const bool hasPkg = !pkgName.empty() && path.find(pkgName) != std::string::npos;
                    const bool isBase = endsWith(path, baseApkSuffix);
                    const bool inDataApp = startsWith(path, dataApp);

                    if (hasPkg && isBase) {
                        score = 4;
                    } else if (hasPkg) {
                        score = 3;
                    } else if (inDataApp && isBase) {
                        score = 2;
                    } else if (isBase) {
                        score = 1;
                    }

                    if (score > bestScore) {
                        bestScore = score;
                        bestPath = std::move(path);
                        if (bestScore == 4) {
                            break;
                        }
                    }
                }
            }
        }

        lineStart = lineEnd + 1;
    }

    return bestPath;
}

// ----------------------------------------------------------------------------
// 6. APK (ZIP) Central Directory Parser + Streaming zlib Decompression
//    Supports STORED (0), DEFLATED (8), zipalign extra padding, and ZIP64.
//    Rejects duplicate target entries to block ZIP-shadowing tamper attacks.
// ----------------------------------------------------------------------------

struct ZipEntryMeta {
    uint16_t compressionMethod = 0;
    uint64_t compressedSize = 0;
    uint64_t uncompressedSize = 0;
    uint64_t localHeaderOffset = 0;
};

static bool findZipEntryInCentralDirectory(
    int fd,
    uint64_t fileSize,
    const std::string& targetName,
    ZipEntryMeta& outMeta
) {
    constexpr uint64_t kMinEocdSize = 22;
    constexpr uint64_t kMaxCommentLen = 65535;
    constexpr uint64_t kMaxCdSize = 64ULL * 1024ULL * 1024ULL;

    if (fileSize < kMinEocdSize) {
        return false;
    }

    const uint64_t maxTail = kMinEocdSize + kMaxCommentLen;
    const size_t tailSize = static_cast<size_t>(fileSize < maxTail ? fileSize : maxTail);
    const uint64_t tailOffset = fileSize - static_cast<uint64_t>(tailSize);

    std::vector<uint8_t> tail(tailSize);
    if (!readAtOffset(fd, tailOffset, tail.data(), tailSize)) {
        return false;
    }

    bool foundEocd = false;
    size_t eocdPos = 0;
    for (size_t i = tailSize - kMinEocdSize; ; --i) {
        if (readU32LE(tail.data() + i) == 0x06054b50u) {
            const uint16_t commentLen = readU16LE(tail.data() + i + 20);
            if (i + kMinEocdSize + commentLen == tailSize) {
                eocdPos = i;
                foundEocd = true;
                break;
            }
        }
        if (i == 0) break;
    }

    if (!foundEocd) {
        return false;
    }

    uint64_t cdEntries = readU16LE(tail.data() + eocdPos + 10);
    uint64_t cdSize = readU32LE(tail.data() + eocdPos + 12);
    uint64_t cdOffset = readU32LE(tail.data() + eocdPos + 16);
    const uint64_t eocdFileOffset = tailOffset + static_cast<uint64_t>(eocdPos);

    // Handle ZIP64 End of Central Directory if sentinel values are present
    if ((cdEntries == 0xFFFFu || cdSize == 0xFFFFFFFFu || cdOffset == 0xFFFFFFFFu) &&
        eocdFileOffset >= 20) {
        uint8_t loc[20];
        if (readAtOffset(fd, eocdFileOffset - 20, loc, sizeof(loc)) &&
            readU32LE(loc) == 0x07064b50u) {
            const uint64_t z64Offset = readU64LE(loc + 8);
            uint8_t z64[56];
            if (z64Offset + sizeof(z64) <= fileSize &&
                readAtOffset(fd, z64Offset, z64, sizeof(z64)) &&
                readU32LE(z64) == 0x06064b50u) {
                cdEntries = readU64LE(z64 + 32);
                cdSize = readU64LE(z64 + 40);
                cdOffset = readU64LE(z64 + 48);
            }
        }
    }

    if (cdSize == 0 || cdSize > kMaxCdSize || cdOffset > fileSize || cdSize > fileSize - cdOffset) {
        return false;
    }

    std::vector<uint8_t> cd(static_cast<size_t>(cdSize));
    if (!readAtOffset(fd, cdOffset, cd.data(), cd.size())) {
        return false;
    }

    size_t pos = 0;
    uint32_t matchCount = 0;
    uint64_t parsedEntries = 0;

    while (pos + 46 <= cd.size() && parsedEntries < cdEntries) {
        if (readU32LE(cd.data() + pos) != 0x02014b50u) {
            return false;
        }

        const uint16_t method = readU16LE(cd.data() + pos + 10);
        uint64_t compSize = readU32LE(cd.data() + pos + 20);
        uint64_t uncompSize = readU32LE(cd.data() + pos + 24);
        const uint16_t nameLen = readU16LE(cd.data() + pos + 28);
        const uint16_t extraLen = readU16LE(cd.data() + pos + 30);
        const uint16_t commentLen = readU16LE(cd.data() + pos + 32);
        uint64_t localOffset = readU32LE(cd.data() + pos + 42);

        const size_t recordLen = 46u + nameLen + extraLen + commentLen;
        if (recordLen > cd.size() - pos) {
            return false;
        }

        if (nameLen == targetName.size() &&
            std::memcmp(cd.data() + pos + 46, targetName.data(), nameLen) == 0) {
            // Resolve ZIP64 extra field (0x0001) if any 32-bit field saturated
            if (uncompSize == 0xFFFFFFFFu || compSize == 0xFFFFFFFFu || localOffset == 0xFFFFFFFFu) {
                const uint8_t* extra = cd.data() + pos + 46 + nameLen;
                size_t epos = 0;
                while (epos + 4 <= extraLen) {
                    const uint16_t headerId = readU16LE(extra + epos);
                    const uint16_t dataSize = readU16LE(extra + epos + 2);
                    epos += 4;
                    if (epos + dataSize > extraLen) break;
                    if (headerId == 0x0001u) {
                        size_t zpos = 0;
                        if (uncompSize == 0xFFFFFFFFu && zpos + 8 <= dataSize) {
                            uncompSize = readU64LE(extra + epos + zpos);
                            zpos += 8;
                        }
                        if (compSize == 0xFFFFFFFFu && zpos + 8 <= dataSize) {
                            compSize = readU64LE(extra + epos + zpos);
                            zpos += 8;
                        }
                        if (localOffset == 0xFFFFFFFFu && zpos + 8 <= dataSize) {
                            localOffset = readU64LE(extra + epos + zpos);
                        }
                        break;
                    }
                    epos += dataSize;
                }
            }

            ++matchCount;
            if (matchCount > 1) {
                return false; // Duplicate entry tampering detected
            }

            outMeta.compressionMethod = method;
            outMeta.compressedSize = compSize;
            outMeta.uncompressedSize = uncompSize;
            outMeta.localHeaderOffset = localOffset;
        }

        pos += recordLen;
        ++parsedEntries;
    }

    return matchCount == 1;
}

static bool computeTargetDexSha256(const std::string& apkPath, uint8_t outDigest[32]) {
    const int fd = open(apkPath.c_str(), O_RDONLY);
    if (fd < 0) {
        return false;
    }

    const off64_t rawSize = lseek64(fd, 0, SEEK_END);
    if (rawSize <= 0) {
        close(fd);
        return false;
    }
    const uint64_t fileSize = static_cast<uint64_t>(rawSize);

    const std::string targetName = decodeString(kEncTargetDex, sizeof(kEncTargetDex), 0x93, 0x1f);
    ZipEntryMeta entry{};
    if (!findZipEntryInCentralDirectory(fd, fileSize, targetName, entry)) {
        close(fd);
        return false;
    }

    // Read Local File Header (LFH) to account for zipalign extra padding
    if (entry.localHeaderOffset > fileSize || fileSize - entry.localHeaderOffset < 30) {
        close(fd);
        return false;
    }

    uint8_t lfh[30];
    if (!readAtOffset(fd, entry.localHeaderOffset, lfh, sizeof(lfh)) ||
        readU32LE(lfh) != 0x04034b50u) {
        close(fd);
        return false;
    }

    const uint16_t lfhNameLen = readU16LE(lfh + 26);
    const uint16_t lfhExtraLen = readU16LE(lfh + 28);
    const uint64_t dataOffset = entry.localHeaderOffset + 30ULL + lfhNameLen + lfhExtraLen;

    if (dataOffset > fileSize || entry.compressedSize > fileSize - dataOffset) {
        close(fd);
        return false;
    }

    constexpr size_t kChunkSize = 32768;
    std::vector<uint8_t> inBuf(kChunkSize);
    Sha256 sha;

    if (entry.compressionMethod == 0) {
        // STORED (uncompressed)
        if (entry.compressedSize != entry.uncompressedSize) {
            close(fd);
            return false;
        }
        uint64_t remaining = entry.uncompressedSize;
        uint64_t cursor = dataOffset;
        while (remaining > 0) {
            const size_t chunk = remaining < kChunkSize ? static_cast<size_t>(remaining) : kChunkSize;
            if (!readAtOffset(fd, cursor, inBuf.data(), chunk)) {
                close(fd);
                return false;
            }
            sha.update(inBuf.data(), chunk);
            cursor += chunk;
            remaining -= chunk;
        }
    } else if (entry.compressionMethod == 8) {
        // DEFLATED (raw deflate stream via standard NDK zlib)
        std::vector<uint8_t> outBuf(kChunkSize);
        z_stream zs{};
        if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
            close(fd);
            return false;
        }

        uint64_t remaining = entry.compressedSize;
        uint64_t cursor = dataOffset;
        uint64_t totalOut = 0;
        bool streamEnded = false;

        while (remaining > 0 && !streamEnded) {
            const size_t chunk = remaining < kChunkSize ? static_cast<size_t>(remaining) : kChunkSize;
            if (!readAtOffset(fd, cursor, inBuf.data(), chunk)) {
                inflateEnd(&zs);
                close(fd);
                return false;
            }
            cursor += chunk;
            remaining -= chunk;

            zs.next_in = inBuf.data();
            zs.avail_in = static_cast<uInt>(chunk);

            do {
                zs.next_out = outBuf.data();
                zs.avail_out = static_cast<uInt>(kChunkSize);

                const int ret = inflate(&zs, Z_NO_FLUSH);
                if (ret != Z_OK && ret != Z_STREAM_END && ret != Z_BUF_ERROR) {
                    inflateEnd(&zs);
                    close(fd);
                    return false;
                }

                const size_t produced = kChunkSize - static_cast<size_t>(zs.avail_out);
                if (produced > 0) {
                    if (produced > entry.uncompressedSize - totalOut) {
                        inflateEnd(&zs);
                        close(fd);
                        return false;
                    }
                    sha.update(outBuf.data(), produced);
                    totalOut += produced;
                }

                if (ret == Z_STREAM_END) {
                    streamEnded = true;
                    break;
                }
                if (ret == Z_BUF_ERROR) {
                    break;
                }
            } while (zs.avail_out == 0 || zs.avail_in > 0);
        }

        inflateEnd(&zs);
        if (!streamEnded || totalOut != entry.uncompressedSize) {
            close(fd);
            return false;
        }
    } else {
        // Unsupported ZIP compression method
        close(fd);
        return false;
    }

    close(fd);
    sha.finalize(outDigest);
    return true;
}

} // namespace ecguard

// ----------------------------------------------------------------------------
// 7. Exported JNI Entry Point
//    Java signature: private static native void verifyDex();
// ----------------------------------------------------------------------------

extern "C" JNIEXPORT void JNICALL
Java_com_emotionalcreator_mod_guard_UrlGuard_verifyDex(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;

    const std::string apkPath = ecguard::findApkPath();
    if (apkPath.empty()) {
        ecguard::terminateProcess();
    }

    uint8_t calculatedDigest[32];
    if (!ecguard::computeTargetDexSha256(apkPath, calculatedDigest)) {
        ecguard::secureZero(calculatedDigest, sizeof(calculatedDigest));
        ecguard::terminateProcess();
    }

    const bool matched = ecguard::verifyDigestConstantTime(calculatedDigest);
    ecguard::secureZero(calculatedDigest, sizeof(calculatedDigest));

    if (!matched) {
        ecguard::terminateProcess();
    }
}
