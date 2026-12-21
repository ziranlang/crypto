import binding

hash = binding.createSha256()
hash.update([97])
hash.update([98, 99])
assert binding.encodeHex(hash.finish()) == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
hash.close()
print('PASS: Python SHA-256 stream')
