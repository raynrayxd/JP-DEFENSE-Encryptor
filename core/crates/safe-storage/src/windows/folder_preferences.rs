use super::*;

const SETTINGS: &str = "folders-v1.ini";
const AUTOFILL: &str = "folder-autofill-v1.ini";
const STARTUP: &str = "startup-v1.ini";
const APPEARANCE: &str = "appearance-v1.ini";
const LANGUAGE: &str = "language-v1.ini";
const APPEARANCE_LIMIT: usize = 2048;
const LOCK: &str = ".folders-v1.lock";
const LIMIT: usize = 4096;

impl SafeDirectory {
    /// None means first launch. A damaged choice is never silently overwritten.
    pub fn read_language_preferences(&self) -> io::Result<Option<bool>> {
        let file=match self.open_input(LANGUAGE) {
            Ok(file)=>file,
            Err(error) if error.kind()==io::ErrorKind::NotFound=>return Ok(None),
            Err(error)=>return Err(error),
        };
        let mut bytes=Vec::new();
        file.take(65).read_to_end(&mut bytes)?;
        match bytes.as_slice() {
            b"version=1\nlanguage=ru\n"=>Ok(Some(false)),
            b"version=1\nlanguage=en\n"=>Ok(Some(true)),
            _=>Err(io::Error::new(io::ErrorKind::InvalidData,"invalid language preference")),
        }
    }
    /// The caller holds the existing profile update lock.
    pub fn replace_language_preferences(&self, english: bool) -> io::Result<()> {
        self.replace_folder_setting(LANGUAGE,if english {
            b"version=1\nlanguage=en\n"
        } else { b"version=1\nlanguage=ru\n" })
    }

    /// A zero-share handle serializes updates within this profile.
    pub fn lock_folder_preferences(&self) -> io::Result<File> {
        self.check_anchors()?;
        let lock = relative_file(
            self._ancestors.last().ok_or_else(|| invalid("missing profile directory"))?,
            OsStr::new(LOCK),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nt::FILE_OPEN_IF,
            nt::FILE_NON_DIRECTORY_FILE,
            ptr::null(),
        )?;
        if information(&lock)?.dwFileAttributes
            & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Err(invalid("invalid folder preferences lock"));
        }
        Ok(lock)
    }

    /// Replace only the profile preferences leaf. Product outputs still use
    /// create-only publication. The caller holds the profile update lock.
    pub fn replace_folder_preferences(&self, bytes: &[u8]) -> io::Result<()> {
        self.replace_folder_setting(SETTINGS, bytes)
    }

    pub fn read_folder_autofill(&self) -> io::Result<bool> {
        let file = match self.open_input(AUTOFILL) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take(5).read_to_end(&mut bytes)?;
        match bytes.as_slice() {
            b"on\n" => Ok(true),
            b"off\n" => Ok(false),
            _ => Err(invalid("invalid folder autofill preference")),
        }
    }

    pub fn replace_folder_autofill(&self, enabled: bool) -> io::Result<()> {
        self.replace_folder_setting(AUTOFILL, if enabled { b"on\n" } else { b"off\n" })
    }

    /// Missing preferences preserve the ordinary window and enable the splash.
    pub fn read_startup_preferences(&self) -> io::Result<(bool, bool)> {
        let file = match self.open_input(STARTUP) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((true, false)),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take(65).read_to_end(&mut bytes)?;
        match bytes.as_slice() {
            b"version=1\nsplash=on\nmaximized=off\n" => Ok((true, false)),
            b"version=1\nsplash=off\nmaximized=off\n" => Ok((false, false)),
            b"version=1\nsplash=on\nmaximized=on\n" => Ok((true, true)),
            b"version=1\nsplash=off\nmaximized=on\n" => Ok((false, true)),
            _ => Err(invalid("invalid startup preferences")),
        }
    }

    /// The caller holds the profile update lock. No paths or secrets are stored.
    pub fn replace_startup_preferences(&self, splash: bool, maximized: bool) -> io::Result<()> {
        let bytes = match (splash, maximized) {
            (true, false) => b"version=1\nsplash=on\nmaximized=off\n".as_slice(),
            (false, false) => b"version=1\nsplash=off\nmaximized=off\n".as_slice(),
            (true, true) => b"version=1\nsplash=on\nmaximized=on\n".as_slice(),
            (false, true) => b"version=1\nsplash=off\nmaximized=on\n".as_slice(),
        };
        self.replace_folder_setting(STARTUP, bytes)
    }

    /// Read only the fixed appearance leaf, pinned against writes and replacement.
    /// Decoding and validation of its contents belong to the appearance model.
    pub fn read_appearance_preferences(&self) -> io::Result<Option<Vec<u8>>> {
        let file = match self.open_input(APPEARANCE) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take((APPEARANCE_LIMIT + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > APPEARANCE_LIMIT {
            return Err(io::Error::new(io::ErrorKind::InvalidData,
                "appearance preferences exceed byte limit"));
        }
        Ok(Some(bytes))
    }

    /// The caller holds the profile update lock. Publication uses the same
    /// fixed-leaf atomic replacement as the other profile preferences.
    pub fn replace_appearance_preferences(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > APPEARANCE_LIMIT {
            return Err(invalid("invalid appearance preferences byte count"));
        }
        self.replace_folder_setting(APPEARANCE, bytes)
    }

    fn replace_folder_setting(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > LIMIT {
            return Err(invalid("folder preferences exceed byte limit"));
        }
        self.check_anchors()?;
        match self.open_input(name) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let mut random = [0u8; 16];
        unsafe {
            nt_ok(BCryptGenRandom(ptr::null_mut(), random.as_mut_ptr(), 16,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG))?;
        }
        let token: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut file = relative_file(
            self._ancestors.last().ok_or_else(|| invalid("missing profile directory"))?,
            OsStr::new(&format!(".folders-{token}.tmp")),
            GENERIC_WRITE | DELETE,
            0,
            nt::FILE_CREATE,
            nt::FILE_NON_DIRECTORY_FILE,
            ptr::null(),
        )?;
        let result = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            self.check_anchors()?;
            recovery::rename_relative(&file, self, OsStr::new(name), true)
        })();
        if result.is_err() {
            let _ = recovery::delete_handle(&file);
        }
        result
    }
}


