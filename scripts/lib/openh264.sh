# Cisco's OpenH264 library for the tests that decode H.264 (sourced, not run).
#
# openh264_fetch <dir> puts Cisco's OpenH264 binary for this computer in <dir> (downloaded from
# ciscobinary.openh264.org unless a checked copy is already there), checks it against the SHA-256
# pinned in crates/transitus-rdp/src/graphics/cisco.rs and prints its absolute path in the form
# native programs take (the Windows form under Git Bash). Never bundle the file: Cisco's patent
# licence covers only its own binary, downloaded where it runs.

OPENH264_PINS="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/crates/transitus-rdp/src/graphics/cisco.rs"

openh264_fetch() {
    local dir="$1" file sha256
    case "$(uname -s)-$(uname -m)" in
        Linux-x86_64) file=libopenh264-2.7.0-linux64.8.so ;;
        Linux-aarch64) file=libopenh264-2.7.0-linux-arm64.8.so ;;
        MINGW*-x86_64 | MSYS*-x86_64) file=openh264-2.7.0-win64.dll ;;
        *)
            echo "Cisco publishes no OpenH264 binary for $(uname -s) $(uname -m)" >&2
            return 1
            ;;
    esac
    sha256="$(grep -A1 "file_name: \"${file}\"" "${OPENH264_PINS}" \
        | sed -n 's/.*sha256: "\([0-9a-f]*\)".*/\1/p')"
    [ -n "${sha256}" ] || { echo "no pinned SHA-256 for ${file} in ${OPENH264_PINS}" >&2; return 1; }
    mkdir -p "${dir}"
    if ! echo "${sha256}  ${dir}/${file}" | sha256sum --check --status 2>/dev/null; then
        curl --proto '=https' -fsSL "https://ciscobinary.openh264.org/${file}.bz2" \
            | bzip2 -dc > "${dir}/${file}.part"
        mv "${dir}/${file}.part" "${dir}/${file}"
        echo "${sha256}  ${dir}/${file}" | sha256sum --check --status \
            || { echo "${file}: its SHA-256 is not the pinned one" >&2; return 1; }
    fi
    printf '%s/%s\n' "$(cd "${dir}" && (pwd -W 2>/dev/null || pwd))" "${file}"
}
