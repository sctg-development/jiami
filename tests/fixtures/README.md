# Compatibility fixtures

`v0.1.0.png` was written by jiami 0.1.0, before directories were supported. The
tests decrypt it to prove that images already published stay readable.

Never regenerate it with a newer version: that would defeat its purpose.

`v0.1.0-test-key.txt` is the matching private key. It is public on purpose,
protects nothing else, and must never be used for real files.
