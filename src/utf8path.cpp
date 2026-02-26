#include "utf8path.h"

// set using the "SetExecutablePath()" function
// after this, it will always return from the "GetExecutablePath_()" function
utf8path::Utf8Path utf8path::Utf8Path::m_executablePath;
// automatically set to "true" after calling the "SetExecutablePath()" function
// so that calling the "GetExecutablePath_()" function always returns the "m_executablePath" variable
std::atomic<bool> utf8path::Utf8Path::m_useInjectedExecutablePath{ false };

#ifdef _WIN32
//
std::string utf8path::AnsiToUtf8(const std::string& par_ansi)
{
	int wchars_num = MultiByteToWideChar(CP_ACP, 0, par_ansi.c_str(), -1, nullptr, 0);
	std::wstring wstr(wchars_num - 1, L'\0');
	MultiByteToWideChar(CP_ACP, 0, par_ansi.c_str(), -1, wstr.data(), wchars_num);

	int utf8_num = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, nullptr, 0, nullptr, nullptr);
	std::string utf8_str(utf8_num - 1, '\0');
	WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, utf8_str.data(), utf8_num, nullptr, nullptr);
	return utf8_str;
}
//
std::wstring utf8path::Utf8ToWide(const std::string& par_utf8)
{
	if (par_utf8.empty())
	{
		return std::wstring(L"");
	}

	std::string utf8 = par_utf8;

	int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.c_str(), -1, nullptr, 0);
	if (size == 0)
	{
		utf8 = AnsiToUtf8(utf8);
		size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.c_str(), -1, nullptr, 0);
		if (size == 0)
		{
			throw std::runtime_error("Utf8ToWide failed");
		}
	}
	std::wstring wide(size - 1, L'\0');
	MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.c_str(), -1, wide.data(), size);
	return wide;
}
//
std::string utf8path::WideToUtf8(const std::wstring& par_wide)
{
	if (par_wide.empty())
	{
		return std::string("");
	}
	int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, par_wide.c_str(), -1, nullptr, 0, nullptr, nullptr);
	if (size == 0)
	{
		throw std::runtime_error("WideToUtf8 failed");
	}
	std::string utf8(size - 1, '\0');
	WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, par_wide.c_str(), -1, utf8.data(), size, nullptr, nullptr);
	return utf8;
}
#endif

//
std::string utf8path::ToUtf8(const std::filesystem::path& par_path)
{
#ifdef _WIN32
	return WideToUtf8(par_path.wstring());
#else
	return par_path.string();
#endif
}

//
void utf8path::SetUtf8Locale()
{
#ifdef _WIN32
	// Configuring the Windows console to use UTF-8
	SetConsoleOutputCP(CP_UTF8);
	SetConsoleCP(CP_UTF8);
#endif
	// Get the current locale (for example, "en_US.UTF-8")
	const char* cur = setlocale(LC_ALL, nullptr);
	std::string current = cur ? cur : "";

	// If it's already UTF-8
	if (current.find("UTF-8") != std::string::npos
		|| current.find("utf-8") != std::string::npos
		|| current.find("UTF8") != std::string::npos
		|| current.find("utf8") != std::string::npos
		)
	{
		//
	}
	else
	{
		// Trying to replace the part after the dot with ".UTF-8"
		std::string candidate;
		auto pos = current.find('.');
		if (pos != std::string::npos)
		{
			candidate = current.substr(0, pos) + ".UTF-8";
		}
		else if (!current.empty())
		{
			candidate = current + ".UTF-8";
		}
		else
		{
			candidate = "C.UTF-8"; // fallback
		}

		// Try installing a new locale
		if (setlocale(LC_ALL, candidate.c_str()))
		{
			current = candidate; // succeeded
		}
		else
		{
			// If it fails, try the environment locale
			candidate = current.empty() ? "C" : current;
			if (setlocale(LC_ALL, candidate.c_str()))
			{
				current = candidate; // succeeded
			}
		}
	}

	try
	{
		std::locale::global(std::locale(current.c_str()));
	}
	catch (...)
	{
		try
		{
			std::locale::global(std::locale(""));
		}
		catch (...)
		{
			std::locale::global(std::locale::classic());
		}
	}
}

//
utf8path::Utf8Path::Utf8Path(const char* const par_path)
	: m_path(par_path)
{
}

//
utf8path::Utf8Path::Utf8Path(const std::string& par_path)
	: m_path(par_path)
{
}

//
utf8path::Utf8Path::Utf8Path(const std::filesystem::path& par_path)
	: m_path(ToUtf8(par_path))
{
}

// Access to a UTF-8 string
const std::string& utf8path::Utf8Path::GetString() const noexcept
{
	return m_path;
}

// Conversion to "std::filesystem::path"
std::filesystem::path utf8path::Utf8Path::ToPath() const
{
#ifdef _WIN32
	return std::filesystem::path(Utf8ToWide(m_path));
#else
	return std::filesystem::path(m_path);
#endif
}

// Adding a path to an existing one (merging paths)
// Note: Returns a new object (does not modify the current object)
utf8path::Utf8Path utf8path::Utf8Path::operator/(const Utf8Path& other) const
{
	return Utf8Path(ToPath() / other.ToPath());
}

// Adding a path to an existing one (merging paths)
// Note: Returns a new object (does not modify the current object)
utf8path::Utf8Path utf8path::Utf8Path::operator/(const std::string& other) const
{
#ifdef _WIN32
	return Utf8Path(ToPath() / std::filesystem::path(Utf8ToWide(other)));
#else
	return Utf8Path(ToPath() / std::filesystem::path(other));
#endif
}

// Adding a path to an existing one (merging paths)
// Note: Modifies the current object
utf8path::Utf8Path& utf8path::Utf8Path::Append(const Utf8Path& other)
{
	std::filesystem::path combined = ToPath() / other.ToPath();
	m_path = ToUtf8(combined);
	return *this;
}

// Adding a path to an existing one (merging paths)
// Note: Modifies the current object
utf8path::Utf8Path& utf8path::Utf8Path::Append(const std::string& other)
{
#ifdef _WIN32
	std::filesystem::path combined = ToPath() / std::filesystem::path(Utf8ToWide(other));
	m_path = ToUtf8(combined);
	return *this;
#else
	std::filesystem::path combined = ToPath() / std::filesystem::path(other);
	m_path = ToUtf8(combined);
	return *this;
#endif
}

// Current working directory
utf8path::Utf8Path utf8path::Utf8Path::GetCurrentDirectory_()
{
	std::error_code ec;
	auto cwd = std::filesystem::current_path(ec);
	if (ec)
	{
		std::cerr << "GetCurrentDirectory failed: " << ec.message() << std::endl;
		return Utf8Path();
	}
	return Normalize(Utf8Path(cwd), NormalizeMode::WEAKLY_CANONICAL);
}

// Set the "m_executablePath" variable (for use on iOS and Android)
// Note: After calling this function, the value of the variable "m_executablePath"
// will always be returned from the function "GetExecutablePath_()"
void utf8path::Utf8Path::SetExecutablePath(const Utf8Path& par_path)
{
	m_executablePath = par_path;
	m_useInjectedExecutablePath.store(true);
}

// Full path to the executable file (".exe" on Windows, binary on Linux/macOS)
// Note: Before using on iOS and Android, you must call "SetExecutablePath()" first
utf8path::Utf8Path utf8path::Utf8Path::GetExecutablePath_()
{
	if (m_useInjectedExecutablePath.load())
	{
		return m_executablePath;
	}
	else
	{
#ifdef _WIN32
		// Windows implementation:
		// Use "GetModuleFileNameW" to retrieve the full path of the current executable
		// Dynamically resize the buffer in case the path is longer than "MAX_PATH"
		std::wstring buffer(MAX_PATH, L'\0');
		DWORD size = 0;

		while (true)
		{
			size = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
			if (size == 0)
			{
				throw std::runtime_error("GetModuleFileNameW failed");
			}

			if (size < buffer.size())
			{
				// Successfully got the full path
				buffer.resize(size);
				return Normalize(Utf8Path(WideToUtf8(buffer)), NormalizeMode::WEAKLY_CANONICAL);
			}

			// If buffer was too small - increase it
			if (GetLastError() == ERROR_INSUFFICIENT_BUFFER)
			{
				buffer.resize(buffer.size() * 2, L'\0');
				continue;
			}
			else
			{
				throw std::runtime_error("Unexpected error in GetModuleFileNameW");
			}
		}
#elif __APPLE__
		// macOS implementation:
		// Use "_NSGetExecutablePath" to get the path of the current executable
		// First call with "nullptr" to get the required buffer size
		uint32_t size = 0;
		_NSGetExecutablePath(nullptr, &size);
		std::vector<char> buffer(size);
		if (_NSGetExecutablePath(buffer.data(), &size) == 0)
		{
			return Normalize(Utf8Path(std::string(buffer.data())), NormalizeMode::WEAKLY_CANONICAL);
		}
		else
		{
			std::cerr << "Error getting executable path." << std::endl;
			return Utf8Path();
		}
#else
		// Linux/Unix implementation:
		// On Linux, "/proc/self/exe" is a symlink to the current executable
		// Use "std::filesystem::read_symlink" to resolve it safely
		std::error_code ec;
		auto path = std::filesystem::read_symlink("/proc/self/exe", ec);
		if (ec)
		{
			std::cerr << "Error getting executable path: " << ec.message() << std::endl;
			return Utf8Path();
		}
		else
		{
			return Normalize(Utf8Path(path), NormalizeMode::WEAKLY_CANONICAL);
		}
#endif
	}
}

// List of files/folders
// par_recursive:
// false - current directory only
// true - recursively (including subdirectories)
std::vector<utf8path::Utf8Path> utf8path::Utf8Path::GetListDirectory(const Utf8Path& par_dir, bool par_recursive)
{
	std::vector<Utf8Path> result;
	std::error_code ec;

	if (par_recursive)
	{
		for (auto& entry : std::filesystem::recursive_directory_iterator(par_dir.ToPath(), ec))
		{
			result.emplace_back(entry.path());
		}
	}
	else
	{
		for (auto& entry : std::filesystem::directory_iterator(par_dir.ToPath(), ec))
		{
			result.emplace_back(entry.path());
		}
	}

	if (ec)
	{
		std::cerr << "GetListDirectory error: " << ec.message() << "\n";
	}

	return result;
}

// Search by mask ("*.txt" etc.), with a recursion option (with support for "*" and "?")
// par_recursive: false - current directory only; true - recursively (including subdirectories)
// par_useRegex: true - use regular expressions to search; false - simple search ("*.ext", "prefix*", "*suffix")
// par_findDir: true - find files and directories; false - find files only
// par_caseInsensitive: true - search is case insensitive; false - sensitive
std::vector<utf8path::Utf8Path> utf8path::Utf8Path::FindByPattern(const Utf8Path& par_dir
	, const std::string& par_pattern
	, bool par_recursive
	, bool par_useRegex
	, bool par_findDir
	, bool par_caseInsensitive
)
{
	// =====IMPORTANT INFORMATION==================================================
	// Case-insensitive search with Unicode: using std::wregex
	// Be aware: std::regex::icase does not guarantee correct Unicode case folding
	// Also note: std::wstring_convert is deprecated in C++17
	// ============================================================================

	std::vector<Utf8Path> result;

	if (!std::filesystem::exists(par_dir.ToPath()) || par_pattern.empty())
	{
		return result;
	}

	struct strForMatch
	{
	public:
		std::string regexPattern;
		std::regex re;              // ASCII/UTF-8 (if "par_caseInsensitive == false")
		std::wregex wre;            // Unicode (if "par_caseInsensitive == true")
		std::string case_1_ext;
		std::string case_2_prefix;
		std::string case_3_suffix;
	};
	strForMatch str;

	if (par_useRegex)
	{
		// Convert wildcard pattern (*, ?) into regex
		str.regexPattern.reserve(par_pattern.size() * 2);
		for (char c : par_pattern)
		{
			switch (c)
			{
			case '*': str.regexPattern += ".*"; break;
			case '?': str.regexPattern += "."; break;
			case '.': case '^': case '$': case '|':
			case '(': case ')': case '[': case ']':
			case '{': case '}': case '+': case '\\':
				str.regexPattern.push_back('\\');
				str.regexPattern.push_back(c);
				break;
			default:
				str.regexPattern.push_back(c);
				break;
			}
		}
		if (par_caseInsensitive)
		{
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable:4996)
#elif defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
			std::wstring_convert<std::codecvt_utf8<wchar_t>> conv;
			std::wstring wpat = conv.from_bytes(str.regexPattern);
#if defined(_MSC_VER)
#pragma warning(pop)
#elif defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
			str.wre = std::wregex(wpat, std::regex::icase);
		}
		else
		{
			str.re = std::regex(str.regexPattern);
		}
	}
	else
	{
		// Case 1: "*.ext" -> match by extension
		if (par_pattern.size() > 2 && par_pattern[0] == '*' && par_pattern[1] == '.')
		{
			str.case_1_ext = par_pattern.substr(1);
		}
		// Case 2: "prefix*" -> starts with
		if (!par_pattern.empty() && par_pattern.back() == '*')
		{
			str.case_2_prefix = par_pattern.substr(0, par_pattern.size() - 1);
		}
		// Case 3: "*suffix" -> ends with
		if (!par_pattern.empty() && par_pattern.front() == '*')
		{
			str.case_3_suffix = par_pattern.substr(1);
		}
	}

	auto matchRegex = [&](const std::filesystem::path& p, const strForMatch& str) -> bool
	{
		try
		{
			if (par_caseInsensitive)
			{
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable:4996)
#elif defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
				std::wstring_convert<std::codecvt_utf8<wchar_t>> conv;
				std::wstring wfilename = conv.from_bytes(ToUtf8(p.filename()));
#if defined(_MSC_VER)
#pragma warning(pop)
#elif defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
				return std::regex_match(wfilename, str.wre);
			}
			else
			{
				return std::regex_match(ToUtf8(p.filename()), str.re);
			}
		}
		catch (...)
		{
			return false;
		}
	};

	auto matchSimple = [&](const std::filesystem::path& p, const strForMatch& str) -> bool
	{
		std::string filename = ToUtf8(p.filename());

		auto cmp = [&](const std::string& a, const std::string& b) {
			if (!par_caseInsensitive)
			{
				return a == b;
			}
			if (a.size() != b.size())
			{
				return false;
			}
			return utf8path::equalsIgnoreCaseUtf8(a, b);
		};

		// Case 1: "*.ext" -> match by extension
		if (par_pattern.size() > 2 && par_pattern[0] == '*' && par_pattern[1] == '.')
		{
			std::string ext = ToUtf8(p.extension());
			return cmp(ext, str.case_1_ext);
		}

		// Case 2: "prefix*" -> starts with
		if (!par_pattern.empty() && par_pattern.back() == '*')
		{
			if (filename.size() < str.case_2_prefix.size())
			{
				return false;
			}
			return cmp(filename.substr(0, str.case_2_prefix.size()), str.case_2_prefix);
		}

		// Case 3: "*suffix" -> ends with
		if (!par_pattern.empty() && par_pattern.front() == '*')
		{
			if (filename.size() < str.case_3_suffix.size())
			{
				return false;
			}
			return cmp(filename.substr(filename.size() - str.case_3_suffix.size()), str.case_3_suffix);
		}

		// Case 4: exact match
		return cmp(filename, par_pattern);
	};

	std::error_code ec;

	if (par_recursive)
	{
		for (auto& entry : std::filesystem::recursive_directory_iterator(par_dir.ToPath(), ec))
		{
			if (entry.is_regular_file()
				|| (par_findDir && entry.is_directory())
				)
			{
				if (par_useRegex ? matchRegex(entry.path(), str) : matchSimple(entry.path(), str))
				{
					result.emplace_back(entry.path());
				}
			}
		}
	}
	else
	{
		for (auto& entry : std::filesystem::directory_iterator(par_dir.ToPath(), ec))
		{
			if (entry.is_regular_file()
				|| (par_findDir && entry.is_directory())
				)
			{
				if (par_useRegex ? matchRegex(entry.path(), str) : matchSimple(entry.path(), str))
				{
					result.emplace_back(entry.path());
				}
			}
		}
	}

	if (ec)
	{
		std::cerr << "FindByPattern error: " << ec.message() << "\n";
	}

	return result;
}

// Search by mask ("*.txt" etc.), with a recursion option (with support for "*" and "?")
// par_recursive: false - current directory only; true - recursively (including subdirectories)
// par_useRegex: true - use regular expressions to search; false - simple search ("*.ext", "prefix*", "*suffix")
// par_findDir: true - find files and directories; false - find files only
// par_caseInsensitive: true - search is case insensitive; false - sensitive
std::vector<utf8path::Utf8Path> utf8path::Utf8Path::FindByPattern(const Utf8Path& par_dir
	, const std::vector<std::string>& par_pattern
	, bool par_recursive
	, bool par_useRegex
	, bool par_findDir
	, bool par_caseInsensitive
)
{
	std::vector<Utf8Path> result;

	if (!std::filesystem::exists(par_dir.ToPath()) || par_pattern.empty())
	{
		return result;
	}

	for (auto& it : par_pattern)
	{
		if (!it.empty())
		{
			std::vector<Utf8Path> temp = FindByPattern(par_dir, it, par_recursive, par_useRegex, par_findDir, par_caseInsensitive);

			if (!temp.empty())
			{
				result.reserve(result.size() + temp.size());
				result.insert(result.end()
					, std::make_move_iterator(temp.begin())
					, std::make_move_iterator(temp.end())
				);
			}
		}
	}

	return result;
}

// Convert a path to canonical form
// par_normalize_mode:
// PURELY_LEXICAL   – purely lexical normalization (string-based only, does not access the filesystem)
// WEAKLY_CANONICAL – resolves existing symbolic links, tolerates non-existent path components
// CANONICAL        – fully canonical form, resolves symbolic links, requires all path components to exist
utf8path::Utf8Path utf8path::Utf8Path::Normalize(const Utf8Path& par_path
	, NormalizeMode par_normalize_mode
	, std::error_code& par_ec
)
{
	std::filesystem::path normalized;

	switch (par_normalize_mode)
	{
	case NormalizeMode::PURELY_LEXICAL:
		normalized = par_path.ToPath().lexically_normal();
		par_ec.clear(); // there can be no mistakes
		break;
	case NormalizeMode::WEAKLY_CANONICAL:
		normalized = std::filesystem::weakly_canonical(par_path.ToPath(), par_ec);
		break;
	case NormalizeMode::CANONICAL:
		normalized = std::filesystem::canonical(par_path.ToPath(), par_ec);
		break;
	default:
		throw std::runtime_error("Normalize failed: invalid \"par_normalize_mode\"");
	}

	if (par_ec)
	{
		std::cerr << "Normalize failed: " << par_ec.message() << std::endl;
		return Utf8Path(par_path.GetString()); // return a copy of the original path if there is an error
	}

	return Utf8Path(normalized);
}

// Convert a path to canonical form
// par_normalize_mode:
// PURELY_LEXICAL   – purely lexical normalization (string-based only, does not access the filesystem)
// WEAKLY_CANONICAL – resolves existing symbolic links, tolerates non-existent path components
// CANONICAL        – fully canonical form, resolves symbolic links, requires all path components to exist
utf8path::Utf8Path utf8path::Utf8Path::Normalize(const Utf8Path& par_path
	, NormalizeMode par_normalize_mode
)
{
	std::error_code ec;
	auto result = Normalize(par_path, par_normalize_mode, ec);

	if (ec)
	{
		std::cerr << "Normalize failed: " << ec.message() << std::endl;
		return Utf8Path(par_path.GetString()); // return a copy of the original path if there is an error
	}

	return result;
}

// File name (basename)
utf8path::Utf8Path utf8path::Utf8Path::GetFileName() const
{
	return Utf8Path(ToPath().filename());
}

// File extension in UTF-8
std::string utf8path::Utf8Path::GetFileExtension(bool withDot) const
{
	std::string ext = ToUtf8(ToPath().extension());
	if (!withDot && !ext.empty() && ext[0] == '.')
	{
		return ext.substr(1); // remove the dot
	}
	return ext;
}

// Parent directory
utf8path::Utf8Path utf8path::Utf8Path::GetParentDirectory() const
{
	return Normalize(Utf8Path(ToPath().parent_path()), NormalizeMode::PURELY_LEXICAL);
}

// Is exists path?
bool utf8path::Utf8Path::IsExists() const
{
	std::error_code ec;
	return std::filesystem::exists(ToPath(), ec);
}

// Is the path a directory?
bool utf8path::Utf8Path::IsDirectory() const
{
	std::error_code ec;
	return std::filesystem::is_directory(ToPath(), ec);
}

// Is the path a regular file?
bool utf8path::Utf8Path::IsFile() const
{
	std::error_code ec;
	return std::filesystem::is_regular_file(ToPath(), ec);
}

// Is the path a symlink?
bool utf8path::Utf8Path::IsSymlink() const
{
	std::error_code ec;
	return std::filesystem::is_symlink(ToPath(), ec);
}

// Create directories (including intermediate ones)
std::error_code utf8path::Utf8Path::CreateDirectories() const
{
	std::error_code ec;
	std::filesystem::create_directories(ToPath(), ec);
	return ec;
}

// Delete a file or empty directory
std::error_code utf8path::Utf8Path::Remove() const
{
	std::error_code ec;
	std::filesystem::remove(ToPath(), ec);
	return ec;
}

// Recursively delete a directory with its contents
std::error_code utf8path::Utf8Path::RemoveAll() const
{
	std::error_code ec;
	std::filesystem::remove_all(ToPath(), ec);
	return ec;
}

// Copy file/folder
std::error_code utf8path::Utf8Path::CopyTo(const Utf8Path& par_dest, bool par_overwrite) const
{
	std::error_code ec;

	auto src_abs = Normalize(*this, NormalizeMode::WEAKLY_CANONICAL, ec);
	if (ec)
	{
		return ec;
	}

	auto dest_abs = Normalize(par_dest, NormalizeMode::WEAKLY_CANONICAL, ec);
	if (ec)
	{
		return ec;
	}

	if (src_abs == dest_abs)
	{
		// The source and destination are the same
		std::cerr << "CopyTo failed: source and destination are the same\n";
		return std::make_error_code(std::errc::invalid_argument);
	}

	if (IsDirectory())
	{
		// Recursive copying of directories
		std::filesystem::copy(ToPath()
			, par_dest.ToPath()
			, par_overwrite 
				? std::filesystem::copy_options::recursive | std::filesystem::copy_options::overwrite_existing
				: std::filesystem::copy_options::recursive
			, ec
		);
	}
	else if (IsFile())
	{
		// Copying a file
		std::filesystem::copy_file(ToPath()
			, par_dest.ToPath()
			, par_overwrite
				? std::filesystem::copy_options::overwrite_existing
				: std::filesystem::copy_options::none
			, ec
		);
	}
	else
	{
		throw std::runtime_error("CopyTo failed: source is neither file nor directory");
	}

	return ec;
}

// Move (rename)
std::error_code utf8path::Utf8Path::MoveTo(const Utf8Path& par_dest, bool par_overwrite) const
{
	std::error_code ec;

	auto src_abs = Normalize(*this, NormalizeMode::WEAKLY_CANONICAL, ec);
	if (ec)
	{
		return ec;
	}

	auto dest_abs = Normalize(par_dest, NormalizeMode::WEAKLY_CANONICAL, ec);
	if (ec)
	{
		return ec;
	}

	if (src_abs == dest_abs)
	{
		// The source and destination are the same
		std::cerr << "MoveTo failed: source and destination are the same\n";
		return std::make_error_code(std::errc::invalid_argument);
	}

	// Temporary path (e.g., "dest.tmp_dir_move_to") to ensure safe copy
	Utf8Path tempDest(par_dest.GetString() + ".tmp_dir_move_to");

	// Clean up any previous temporary directory
	std::filesystem::remove_all(tempDest.ToPath(), ec); // cleanup temp
	if (ec)
	{
		return ec;
	}

	// Step 1: Copy source -> temporary destination
	std::error_code copy_ec = CopyTo(tempDest, true);
	if (copy_ec)
	{
		// Copy failed, rollback: remove partial temp data
		std::error_code cleanup_ec;
		std::filesystem::remove_all(tempDest.ToPath(), cleanup_ec); // cleanup temp
		if (cleanup_ec)
		{
			std::cerr << "Warning: cleanup failed for "
				<< tempDest.GetString()
				<< " : " << cleanup_ec.message() << "\n";
		}
		return copy_ec;
	}

	// Step 2: If overwrite is allowed, remove existing destination
	if (par_overwrite && std::filesystem::exists(par_dest.ToPath()))
	{
		std::filesystem::remove_all(par_dest.ToPath(), ec);
		if (ec)
		{
			// Failed to remove existing destination
			std::error_code cleanup_ec;
			std::filesystem::remove_all(tempDest.ToPath(), cleanup_ec); // cleanup temp
			if (cleanup_ec)
			{
				std::cerr << "Warning: cleanup failed for "
					<< tempDest.GetString()
					<< " : " << cleanup_ec.message() << "\n";
			}
			return ec;
		}
	}

	// Step 3: Atomically rename temp -> final destination
	std::filesystem::rename(tempDest.ToPath(), par_dest.ToPath(), ec);
	if (ec)
	{
		// Rename failed, rollback: remove temp
		std::error_code cleanup_ec;
		std::filesystem::remove_all(tempDest.ToPath(), cleanup_ec); // cleanup temp
		if (cleanup_ec)
		{
			std::cerr << "Warning: cleanup failed for "
				<< tempDest.GetString()
				<< " : " << cleanup_ec.message() << "\n";
		}
		return ec;
	}

	// Step 4: Remove original source
	std::filesystem::remove_all(ToPath(), ec);
	return ec;
}
