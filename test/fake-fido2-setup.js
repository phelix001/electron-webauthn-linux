// Jest globalSetup: runs in the real process (Jest sandboxes process.env in tests,
// so child processes would not see a PATH change made there). Creates fake
// fido2-token/-cred/-assert scripts and prepends them to PATH.
const { chmodSync, mkdtempSync, writeFileSync } = require('fs');
const { tmpdir } = require('os');
const { join } = require('path');
const { createHash } = require('crypto');

module.exports = async () => {
  const dir = mkdtempSync(join(tmpdir(), 'fake-fido2-'));
  const log = join(dir, 'assert.log');
  const pinFlag = join(dir, 'pinflag');
  const script = (name, body) => {
    const p = join(dir, name);
    writeFileSync(p, `#!/bin/bash\n${body}\n`);
    chmodSync(p, 0o755);
  };
  // -L -k: resident credentials for an rp, per fido2-token(1) of libfido2 1.17 (PIN on stdin, must be 1234).
  script('fido2-token', `[ "$1" = "-L" ] && [ "$2" = "-k" ] && { read -r pin; [ "$pin" = "1234" ] || { echo "bad pin" >&2; exit 3; }
  echo "00: b3RoZXJjcmVk Other User b3RoZXI= es256 uvopt+id nopay"; echo "01: cmVzaWRlbnRjcmVk Some User dXNlcjE= es256 uvopt+id nopay"; exit 0; }
[ "$1" = "-L" ] && { [ -f ${join(dir, 'nodevice')} ] && exit 0; echo "/dev/hidraw9: vendor=0x1, product=0x2 (Fake)"; exit 0; }
[ "$1" = "-I" ] && { echo "options: rk, up, $(cat ${pinFlag})"; exit 0; }
exit 1`);
  // libfido2 prints authenticator data CBOR-wrapped: 0x58 <len> <rpIdHash(32) flags(1) counter(4)>.
  const authData = Buffer.concat([
    Buffer.from([0x58, 37]),
    createHash('sha256').update('example.com').digest(),
    Buffer.from([0x05, 0, 0, 0, 1]),
  ]).toString('base64');
  // Per fido2-cred(1): input = base64 hash, rp id, user name, base64 user id; output = hash, rp, fmt, authdata, credid, sig, cert.
  script('fido2-cred', `echo "ARGS: $*" > ${log}.cred
uv=0; f=""
while [ -n "$1" ]; do
  [ "$1" = "-v" ] && uv=1
  [ "$1" = "-i" ] && f="$2"
  shift
done
[ -f "$f" ] || { echo "no -i file" >&2; exit 2; }
# A CTAP 2.0 key rejects the uv option outright and demands its PIN whenever one is set.
if [ "$(cat ${pinFlag})" = "clientPin" ]; then
  [ $uv = 1 ] && { echo "fido2-cred: fido_dev_make_cred: FIDO_ERR_UNSUPPORTED_OPTION" >&2; exit 1; }
  uv=1
fi
[ "$(sed -n 1p "$f" | base64 -d | wc -c | tr -d " ")" = 32 ] || { echo "hash not 32 bytes base64" >&2; exit 4; }
[ "$(sed -n 4p "$f" | base64 -d)" = "u1" ] || { echo "user id not base64" >&2; exit 4; }
if [ $uv = 1 ]; then read -r pin; [ "$pin" = "1234" ] || { echo "bad pin" >&2; exit 3; }; fi
echo "aGFzaA=="; echo "example.com"; echo "packed"; echo "${authData}"; echo "Y3JlZGlk"; echo "c2ln"; echo "Y2VydA=="`);
  // Logs argv, requires the -i request file, reads the PIN from stdin when -v or -t pin=true is given (must be 1234).
  script('fido2-assert', `echo "ARGS: $*" > ${log}
uv=0; pinopt=0; rk=0; f=""
while [ -n "$1" ]; do
  [ "$1" = "-v" ] && uv=1
  [ "$1" = "-r" ] && rk=1
  [ "$1" = "-t" ] && [ "$2" = "pin=true" ] && pinopt=1
  [ "$1" = "-i" ] && f="$2"
  shift
done
[ -f "$f" ] || { echo "no -i file" >&2; exit 2; }
# A CTAP 2.0 key rejects the uv option outright; the PIN has to be requested with -t pin=true.
if [ "$(cat ${pinFlag})" = "clientPin" ] && [ $uv = 1 ]; then
  echo "fido2-assert: fido_dev_get_assert: FIDO_ERR_UNSUPPORTED_OPTION" >&2; exit 1
fi
if [ $uv = 1 ] || [ "$pinopt" = 1 ]; then
  read -r pin
  echo "PIN: $pin" >> ${log}
  [ "$pin" = "1234" ] || { echo "bad pin" >&2; exit 3; }
fi
[ "$(sed -n 1p "$f" | base64 -d | wc -c | tr -d " ")" = 32 ] || { echo "hash not 32 bytes base64" >&2; exit 4; }
# Resident credential (-r, no credential id in the request): the user id is printed as well.
if [ $rk = 1 ] && [ -z "$(sed -n 3p "$f")" ]; then
  echo "aGFzaA=="; echo "example.com"; echo "${authData}"; echo "c2ln"; echo "dXNlcjE="; exit 0
fi
[ "$(sed -n 3p "$f" | base64 -d)" = "cred" ] || { echo "cred id not base64" >&2; exit 4; }
echo "aGFzaA=="; echo "example.com"; echo "${authData}"; echo "c2ln"`);
  process.env.FAKE_FIDO2_DIR = dir;
  process.env.PATH = `${dir}:${process.env.PATH}`;
};
