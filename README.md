# JP DEFENSE Encryptor

**File and folder encryption on your Windows PC.**

![JP DEFENSE Encryptor animated title](assets/cover.gif)

**Windows x64** · **0.9 Beta** · **Closed source**

[Releases](https://github.com/raynrayxd/JP-DEFENSE-Encryptor/releases) · [Watch the workflow](#watch-the-workflow) · [How it works](#how-it-works) · [Getting started](#getting-started) · [Technical details](#technical-details)

Encrypt photos, documents, videos, archives and other ordinary readable files. JP DEFENSE works with their bytes, so it does not need to recognize a file format or convert its contents.

Encryption, verification and restoration run locally. They do not require an internet connection or an application account.

> [!IMPORTANT]
> This is an experimental Beta. Start with test copies, check that you can restore them, and keep an independent protected backup of important documents. A professional independent cryptographic audit has not been completed.

## Availability

This page is being prepared for a future release. **No public download is available yet.**

| Item | Current status |
| --- | --- |
| Application | JP DEFENSE Encryptor 0.9 Beta |
| Package | Portable application for Windows x64 |
| Candidate interface | English and Russian |
| Evaluated environment | Windows 11 x64, local NTFS drive |
| Source code | Not included in this repository |
| Public release and final usage terms | In preparation |

Compatibility with other Windows versions, file systems and network locations requires separate verification.

## Watch the workflow

### Encrypt ten different file types

The example includes JPG, PNG, PDF, DOCX, TXT, XLSX, PPTX, MP4, MP3 and ZIP files. Each selected file becomes a separate task. The recording shows the source files, encryption, ten containers and their ten matching keys.

![Encrypt ten files and inspect the resulting containers and key files](assets/encrypt-files.gif)

[Full-size GIF](assets/encrypt-files.gif) · [Still image](assets/encrypt-files-poster.png)

### Restore the files

Choose the containers, their matching keys, the password and an output folder. Here all ten restored files matched their originals by size and SHA-256. The recording also shows the restored folder, the restored image and the text document.

![Restore ten files, inspect the output and view the restored image and text](assets/restore-files.gif)

[Full-size GIF](assets/restore-files.gif) · [Still image](assets/restore-files-poster.png)

### Encrypt a folder or a mixed queue

A folder containing five files and three subfolders becomes one container with one key. After restoration, all five files matched their originals and the folder structure was preserved, including the empty subfolder.

The second example adds two separate files and one folder to the same queue. Three tasks produce three containers and three keys.

![Encrypt and restore a folder, then encrypt two files and one folder in a mixed queue](assets/folders-and-queue.gif)

[Full-size GIF](assets/folders-and-queue.gif) · [Still image](assets/folders-and-queue-poster.png)

### Optional integrity check

**A separate Verify operation is optional.** Use it when you want an additional full integrity check of a container. It does not save restored documents. Testing restoration and comparing the restored files with their originals is a separate check.

<details>
<summary><strong>Watch the optional Verify operation</strong></summary>

![Optional container integrity check, with the completion result held on screen](assets/verify-optional.gif)

[Full-size GIF](assets/verify-optional.gif) · [Still image](assets/verify-optional-poster.png)

</details>

These recordings use synthetic test files in the actual 0.9 Beta application. Completion results remain visible for six or seven seconds. Captions, cropped views, held result frames and shortened pauses make the steps easier to read; the recordings are not performance benchmarks. The image example uses project artwork. The optional check comes from an earlier recording of the same application binary.

## How it works

Each successfully encrypted task produces a pair:

| File | What it contains |
| --- | --- |
| `.jenc` | The encrypted contents of one selected file or folder |
| `.jkey` | Random secret data used together with your password to derive the encryption key |

**To restore your data, you need the container, its matching key file and the password.** The key file does not contain your password or a copy of the original document. A key from another task will not work, even if the password is the same.

### Separate files or a whole folder

| You add to the queue | Result if every task succeeds |
| --- | --- |
| 7 separate photos | 7 containers and 7 matching key files |
| 1 folder containing those 7 photos | 1 container and 1 key file for the whole folder |
| 2 separate files and 1 folder | 3 containers and 3 matching key files |

A folder container includes its files and subfolders. Empty files and empty subfolders are preserved. Files and folders can share the same queue. One password is entered for the queue; each task gets its own random key file.

Keep key files separately from their containers and make protected backups. Two folders on the same computer with the same access permissions do not provide meaningful separation by themselves.

## Getting started

When a release is available, extract the **entire portable ZIP** into a separate local folder and run `JP-DEFENSE.exe`. Keep the included DLLs, resources and license notices with the program. The packaged library requires Microsoft Visual C++ Redistributable v14 x64.

### Encrypt

1. Open **Encrypt** and add files or folders through the picker or by dragging them into the program.
2. Check where the containers and key files will be saved.
3. Enter a password of at least 12 characters, repeat it and start encryption.
4. Wait for each task's final result. Save its container and matching key file.

The original files remain in place. After writing the result, the program reads the saved data again to check its length and checksum. This readback is not a substitute for testing restoration yourself.

### Decrypt

Open **Decrypt**, select the container and matching key file, enter the password and choose an output folder. The program determines whether to restore a file or a folder. Existing output with the same name is not overwritten; choose another location if there is a conflict.

The restored result is an ordinary unencrypted file or folder. Protect the output location accordingly.

### Optional: Verify

For an additional integrity check, open **Verify**, choose a container and its matching key, and enter the password. The program reads the whole container without saving restored documents. A cancelled check is incomplete. This separate operation is optional.

## Questions before you start

<details>
<summary><strong>Can I encrypt a photo, video or an unfamiliar file type?</strong></summary>

Yes. Encryption does not depend on a list of file extensions. It does not re-encode media or convert documents. The source must still be a regular readable file, and access, path, size and resource limits apply.

Symbolic links and Windows reparse points are not supported. Objects that cannot be read are rejected.

</details>

<details>
<summary><strong>What if I lose the password or key file?</strong></summary>

The program cannot restore the contents through its built-in tools without the required password and matching key file. A key file from another container cannot replace the missing one. Keep protected backups before relying on the encrypted copy.

</details>

<details>
<summary><strong>What if an operation is cancelled or interrupted?</strong></summary>

Wait for cancellation to finish and read the task result. The program may need time to finish a write or clean up temporary objects. Successfully saved results remain on disk.

The key and container are saved in sequence. One may already exist when an error occurs, and a late error may concern an already saved result. Check the reported paths before removing anything.

The **After an interruption** section checks recovery records and associated objects and offers actions for the results it finds. Recovery is not guaranteed and cannot retrieve a missing password or key file.

</details>

<details>
<summary><strong>What information remains visible?</strong></summary>

The contents and internal metadata are encrypted. The container's external name, location and size remain visible in File Explorer. Its header contains the information required to process the format and password.

Restoration may write temporary unencrypted data to disk. Windows can retain information in system files or dumps; copied passwords may remain on the clipboard. An encrypted container does not protect documents already opened on an infected computer.

</details>

## Technical details

<details>
<summary><strong>Algorithms, password processing and integrity checks</strong></summary>

| Component | Implementation |
| --- | --- |
| Cryptographic library | libsodium |
| Password processing | Argon2id 1.3, work parameter 3 |
| Password-processing memory | 64 or 256 MiB profiles |
| Key derivation | HKDF-SHA-256, combining password-derived material with the random key-file secret |
| Authenticated stream encryption | XChaCha20-Poly1305 |
| Container format | JENCv2 |
| Data chunk size | Up to 1 MiB |

The application also needs memory for its interface, buffers and other work. The 64 and 256 MiB figures describe password processing, not total application memory. Parameters stored in the container are used again during restoration.

Files are processed in chunks rather than loaded into memory in full. Verification and restoration check authentication, block order and count, lengths, the final record, the content's SHA-256 and the absence of trailing data. Folder structure is checked too. Restoration can read the container more than once.

For reference, see the library's documentation on [password hashing](https://doc.libsodium.org/password_hashing/default_phf) and [encrypted streams](https://doc.libsodium.org/secret-key_cryptography/secretstream). These links describe library primitives, not an audit of JP DEFENSE.

</details>

## Help and problem reports

The built-in help explains the operations. In **Report a problem**, you can choose which details to include, review the report and save a local text file. The program does not send it automatically.

When reporting a problem, include the application version, Windows version, operation, exact error and steps to reproduce it with test files. Review any diagnostic text before sharing it. Keep passwords, key files and personal documents out of reports.

---

**JP DEFENSE Encryptor** · Windows file and folder encryption · Experimental Beta
