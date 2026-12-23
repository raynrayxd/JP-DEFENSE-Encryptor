# JP - DEFENSE Encryptor

**Encrypt files and folders on your Windows computer.**

![JP - DEFENSE animated cover](assets/cover.gif)

**Windows x64 · 0.9 Beta · Core source available**

[Releases](https://github.com/raynrayxd/JP-DEFENSE-Encryptor/releases) · [See it in action](#see-it-in-action) · [How it works](#how-it-works) · [Getting started](#getting-started) · [Technical details](#technical-details) · [Core source](core/)

Encrypt photos, documents, videos, archives and other ordinary files that the program can read. It does not need to recognize their format or convert their contents.

Encryption, verification and restoration run locally. They do not require an internet connection or an application account.

> [!IMPORTANT]
> This is experimental beta software. Start with test copies, check that you can restore them, and keep an independent, protected copy of important documents that you can open without JP - DEFENSE. An independent professional cryptographic audit has not been conducted.

## About the application

| Item | Current status |
| --- | --- |
| Program | JP - DEFENSE Encryptor 0.9 Beta |
| Package | Portable version for Windows x64 |
| Interface languages | English and Russian |
| Test environment | Windows 11 x64, local fixed NTFS drive |
| Source code | [Core libraries and CLI](core/); desktop interface source not included |

The source in `core/` is published without a JP-DEFENSE project license. Third-party components retain their own licenses.

For file operations, use folders on a local fixed (non-removable) NTFS drive. Network folders and removable drives are not supported for direct processing. Compatibility with other Windows versions requires separate verification.

## See it in action

### Encrypting ten different file types

The example uses JPG, PNG, PDF, DOCX, TXT, XLSX, PPTX, MP4, MP3 and ZIP files. Each selected file becomes a separate job. The demonstration shows the original files, encryption, ten containers and ten matching key files.

![Encrypting files](assets/encrypt-files.gif)

[Full-size GIF](assets/encrypt-files.gif) · [Still image](assets/encrypt-files-poster.png)

### Encrypting a folder and a mixed queue

You can add a whole folder as one job. When encryption succeeds, the program creates one container and one key file for it, regardless of the number of files inside, subject to the program's limits. You need that pair and the password to restore the folder.

In the example, a folder containing five files and three subfolders is encrypted as one job.

A mixed queue contains two individual files and one folder. If all three jobs succeed, the result is three containers and three matching key files.

![Folder and mixed queue](assets/folders-and-queue.gif)

[Full-size GIF](assets/folders-and-queue.gif) · [Still image](assets/folders-and-queue-poster.png)

### Restoring files and a folder

Add the containers, select the key folder and the output folder, then enter the password. In the example, the sizes and SHA-256 checksums of all ten restored files matched the originals.

In the folder example, all five files matched after restoration, and the folder structure was preserved, including an empty subfolder.

<details>
<summary><strong>Watch files and a folder being restored</strong></summary>

![Restoring files and a folder](assets/restore-files.gif)

[Full-size GIF](assets/restore-files.gif) · [Still image](assets/restore-files-poster.png)

</details>

### Additional integrity check

**The separate Verify operation is optional.** It checks a container's integrity using its key and password without saving decrypted files. You can separately compare restored files with the originals after decryption.

<details>
<summary><strong>Watch the optional Verify operation</strong></summary>

![Optional container verification](assets/verify-optional.gif)

[Full-size GIF](assets/verify-optional.gif) · [Still image](assets/verify-optional-poster.png)

</details>

## How it works

Each successfully completed encryption job creates a pair of files:

| File | What it contains |
| --- | --- |
| `.jenc` | The encrypted contents of one selected file or folder |
| `.jkey` | Random secret data used with the password to derive the encryption key |

**Restoration requires the container, its matching key file and the password.** The key file does not contain the password or a copy of the original document. A key from another job will not work, even if the same password was used.

### Individual files or a whole folder

| Added to the queue | Result if all jobs succeed |
| --- | --- |
| Seven individual photos | Seven containers and seven matching key files |
| One folder containing those seven photos | One container and one key file for the whole folder |
| Two individual files and one folder | Three containers and three key files |

A folder container includes its files and subfolders. Empty files and empty subfolders are preserved. A queue can contain both files and folders. One password is entered for the queue, and each job gets its own random key file.

Keep key files separate from containers and make protected backups. Two folders on the same computer with identical access permissions do not provide reliable separation by themselves.

## Getting started

Extract the **entire portable ZIP package** into a separate local folder and run `JP-DEFENSE.exe`. Keep the included DLLs, resources and license notices alongside the program. The library in the package requires Microsoft Visual C++ Redistributable v14 x64.

### Encrypt

1. Open **Encrypt** and add files or folders using the file picker or by dragging them into the program.
2. Check where the containers and key files will be saved.
3. Enter a password of at least 12 characters, enter it again and start encryption.
4. Wait for the final result of each job. For each successful job, keep its container and matching key file.

The original files remain in place. After writing the result, the program reads the saved data again and checks its length and checksum. This does not replace checking restoration yourself.

### Decrypt

Open **Decrypt** and add a container. For one container added separately, select its key file manually. For a queue, choose the key folder: the program looks for keys by the container names. For example, it looks for `document.jkey` for `document.jenc`. Matching names help locate a key but do not prove that it is the right one.

Enter the password, choose an output folder and start decryption. One password is used for the entire queue. Restore containers with different passwords in separate runs. The program determines whether to restore a file or a folder. An existing result with the same name is not overwritten. If the name is already in use, choose another location.

Restored files are no longer protected by the container's encryption. When a folder is restored, its files and structure are preserved, but access permissions, dates and system attributes are not restored.

### Optional verification

To check integrity, open **Verify**, select a container and its matching key file, then enter the password. The program reads the entire container without saving restored documents. A canceled check remains incomplete. This separate operation is optional.

## Questions before you begin

<details>
<summary><strong>Can I encrypt a photo, video or a file in an unfamiliar format?</strong></summary>

Yes. Encryption is not limited to a list of extensions. The program does not re-encode media files or convert documents. The source must be an ordinary file that can be read. Restrictions on access, paths, size and available resources still apply.

</details>

<details>
<summary><strong>Why might the program reject a file or folder?</strong></summary>

Some Windows objects use a mechanism called a reparse point. For example, a symbolic link or folder junction can look like an ordinary file or folder but point to data elsewhere.

The program does not support such objects. If one is inside a selected folder, the folder cannot be encrypted as a whole. Find where the data itself is stored and select ordinary files or a folder without such objects on a local fixed (non-removable) NTFS drive. Objects that cannot be read are also rejected.

An ordinary Windows shortcut with a `.lnk` extension is a separate file. It is not the same as a symbolic link or folder junction.

</details>

<details>
<summary><strong>What are the queue limits?</strong></summary>

A queue can contain up to 1000 jobs. When all selected sources are analyzed together, up to 1000 files and subfolders are counted in total. An individual file and an empty folder each count as one.

Within a selected folder, a relative path can contain up to 16 parts, including folder names and the file name. The selected folder itself is not included in that count. Other path-length limits still apply.

</details>

<details>
<summary><strong>What happens if I lose the password or key file?</strong></summary>

Without the correct password and matching key file, the program's built-in tools cannot restore the contents. A key file from another container cannot replace the lost one. Make protected backups before relying on an encrypted copy.

</details>

<details>
<summary><strong>What if an operation is canceled or interrupted?</strong></summary>

Wait for cancellation to finish and read the job result. The program may need time to finish writing or clean up temporary objects. Successfully saved results remain on disk.

The key file and container are saved in sequence. By the time an error occurs, one of them may already exist, and a late error may concern a result that has already been saved. Check the indicated paths before deleting files.

In **After an interruption**, you can check recovery records and associated objects. If the check completes without errors, the program shows which actions are available for eligible items. Recovery is not guaranteed. This section cannot retrieve a lost password or key file.

</details>

<details>
<summary><strong>What information remains visible?</strong></summary>

The contents and internal metadata are encrypted. The container's external file name, location and size remain visible in File Explorer. Its header contains information needed to process the format and password.

During restoration, temporary unencrypted data may be written to disk. Windows may retain information in system files or memory dumps, and a copied password may remain on the clipboard. An encrypted container does not protect documents already open on an infected computer.

</details>

## Technical details

<details>
<summary><strong>Algorithms, password processing and integrity checks</strong></summary>

| Component | Implementation |
| --- | --- |
| Cryptographic library | libsodium |
| Password processing | Argon2id 1.3, computational cost parameter 3 |
| Memory for password processing | 64 or 256 MiB profiles |
| Key derivation | HKDF-SHA-256 combining the password-processing result with a random secret from the key file |
| Authenticated stream encryption | XChaCha20-Poly1305 |
| Container format | JENCv2 |
| Data chunk size | Up to 1 MiB |

The application also needs memory for its interface, buffers and other operations. The 64 and 256 MiB figures apply to password processing, not total memory use. During restoration, the parameters saved in the container are used again.

Files are processed in chunks, so they do not need to be loaded into memory all at once. Verification and restoration check authenticity, the order and number of chunks, lengths, the final record, the SHA-256 checksum of the contents and the absence of extra data at the end. Folder structure is checked too. During restoration, a container may be read more than once.

More about the library: [password hashing](https://doc.libsodium.org/password_hashing/default_phf) and [stream encryption](https://doc.libsodium.org/secret-key_cryptography/secretstream). These pages describe the library's cryptographic mechanisms; they are not an audit of JP - DEFENSE.

</details>

## Help and reporting problems

The built-in Help explains the operations. In **Report a problem**, you can choose information to include, preview it and save a local text file. The program does not send it automatically.

When asking for help, provide the program and Windows versions, the operation, the exact error message and steps that reproduce the problem using test files. Review the diagnostic text before sharing it. Do not include passwords, key files or personal documents in reports.

Contact: [jpdefense.contact@proton.me](mailto:jpdefense.contact@proton.me).

---

**JP - DEFENSE Encryptor** · File and folder encryption for Windows · Experimental beta

<p align="center">
  <a href="https://github.com/raynrayxd/JP-DEFENSE-Encryptor/releases/download/v0.9.0-beta.1/JP-DEFENSE-Encryptor-0.9-Beta-Windows-x64-Portable.zip">
    <img src="https://raw.githubusercontent.com/raynrayxd/JP-DEFENSE-Encryptor/f4d1c6f9a2f21e911d8530a323b7e8332bc594e6/assets/download.svg" alt="Download JP - DEFENSE Encryptor for Windows x64 - Portable ZIP" width="640">
  </a>
</p>
