#pragma once
#ifndef UTF8PATH_H
#define UTF8PATH_H

#include <string>
#include <vector>
#include <filesystem>
#include <algorithm>
#include <regex>
#include <system_error>
#include <stdexcept>
#include <iostream>
#include <type_traits>
#include <atomic>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <limits.h>
#endif
#endif

#include <locale>

// =====IMPORTANT INFORMATION====================================================
// std::wstring_convert and <codecvt> deprecated in C++17
// Consider using an alternative (ICU, Boost.Locale, or a custom UTF-8 converter)
// ==============================================================================

namespace utf8path
{
#ifdef _WIN32
	std::string AnsiToUtf8(const std::string& par_ansi);
	std::wstring Utf8ToWide(const std::string& par_utf8);
	std::string WideToUtf8(const std::wstring& par_wide);
#endif

	std::string ToUtf8(const std::filesystem::path& par_path);

	void SetUtf8Locale();

	// Case-insensitive string comparison
	inline bool equalsIgnoreCaseUtf8(const std::string& a, const std::string& b, const std::locale& loc = std::locale(""))
	{
		// UTF-8 -> wstring conversion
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
		std::wstring wa = conv.from_bytes(a);
		std::wstring wb = conv.from_bytes(b);
#if defined(_MSC_VER)
#pragma warning(pop)
#elif defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

		if (wa.size() != wb.size())
		{
			return false;
		}

		return std::equal(wa.begin(), wa.end(), wb.begin(), wb.end(),
			[&](wchar_t ac, wchar_t bc) {
			return std::tolower(ac, loc) == std::tolower(bc, loc);
		});
	}

	// Normalization modes for Utf8Path
	// PURELY_LEXICAL   – purely lexical normalization (string-based only, does not access the filesystem)
	// WEAKLY_CANONICAL – resolves existing symbolic links, tolerates non-existent path components
	// CANONICAL        – fully canonical form, resolves symbolic links, requires all path components to exist
	enum class NormalizeMode : int
	{
		PURELY_LEXICAL = 1, // purely lexical normalization (string-based only, does not access the filesystem)
		WEAKLY_CANONICAL,   // resolves existing symbolic links, tolerates non-existent path components
		CANONICAL           // fully canonical form, resolves symbolic links, requires all path components to exist
	};
	inline const char* to_string(NormalizeMode mode)
	{
		switch (mode)
		{
		case NormalizeMode::PURELY_LEXICAL:
			return "PURELY_LEXICAL";
		case NormalizeMode::WEAKLY_CANONICAL:
			return "WEAKLY_CANONICAL";
		case NormalizeMode::CANONICAL:
			return "CANONICAL";
		default:
			throw std::runtime_error("utf8path::NormalizeMode: UNKNOWN");
		}
	}

	//A universal wrapper class for paths that always stores the path in UTF-8 ("std::string")
	//Automatically converts to "std::filesystem::path" for any platform
	class Utf8Path
	{
	public:
		Utf8Path() = default;
		explicit Utf8Path(const char* const par_path);
		explicit Utf8Path(const std::string& par_path);
		explicit Utf8Path(const std::filesystem::path& par_path);

		// Access to a UTF-8 string
		const std::string& GetString() const noexcept;

		// Swap path
		void Swap(Utf8Path& other) noexcept { m_path.swap(other.m_path); }

		// Conversion to "std::filesystem::path"
		std::filesystem::path ToPath() const;

		// Adding a path to an existing one (merging paths)
		// Note: Returns a new object (does not modify the current object)
		Utf8Path operator/(const Utf8Path& other) const;

		// Adding a path to an existing one (merging paths)
		// Note: Returns a new object (does not modify the current object)
		Utf8Path operator/(const std::string& other) const;

		// Adding a path to an existing one (merging paths)
		// Note: Modifies the current object
		Utf8Path& Append(const Utf8Path& other);

		// Adding a path to an existing one (merging paths)
		// Note: Modifies the current object
		Utf8Path& Append(const std::string& other);

		// =========================
		// Special static methods
		// =========================

		// Current working directory
		static Utf8Path GetCurrentDirectory_();

		// Set the "m_executablePath" variable (for use on iOS and Android)
		// Note: After calling this function, the value of the variable "m_executablePath"
		// will always be returned from the function "GetExecutablePath_()"
		static void SetExecutablePath(const Utf8Path& par_path);

		// Full path to the executable file (".exe" on Windows, binary on Linux/macOS)
		// Note: Before using on iOS and Android, you must call "SetExecutablePath()" first
		static Utf8Path GetExecutablePath_();

		// List of files/folders
		// par_recursive:
		// false - current directory only
		// true - recursively (including subdirectories)
		static std::vector<Utf8Path> GetListDirectory(const Utf8Path& par_dir, bool par_recursive = false);

		// Search by mask ("*.txt" etc.), with a recursion option (with support for "*" and "?")
		// par_recursive: false - current directory only; true - recursively (including subdirectories)
		// par_useRegex: true - use regular expressions to search; false - simple search ("*.ext", "prefix*", "*suffix")
		// par_findDir: true - find files and directories; false - find files only
		// par_caseInsensitive: true - search is case insensitive; false - sensitive
		static std::vector<Utf8Path> FindByPattern(const Utf8Path& par_dir
			, const std::string& par_pattern
			, bool par_recursive = false
			, bool par_useRegex = true
			, bool par_findDir = true
			, bool par_caseInsensitive = true
		);

		// Search by mask ("*.txt" etc.), with a recursion option (with support for "*" and "?")
		// par_recursive: false - current directory only; true - recursively (including subdirectories)
		// par_useRegex: true - use regular expressions to search; false - simple search ("*.ext", "prefix*", "*suffix")
		// par_findDir: true - find files and directories; false - find files only
		// par_caseInsensitive: true - search is case insensitive; false - sensitive
		static std::vector<Utf8Path> FindByPattern(const Utf8Path& par_dir
			, const std::vector<std::string>& par_pattern
			, bool par_recursive = false
			, bool par_useRegex = true
			, bool par_findDir = true
			, bool par_caseInsensitive = true
		);

		// Convert a path to canonical form
		// par_normalize_mode:
		// PURELY_LEXICAL   – purely lexical normalization (string-based only, does not access the filesystem)
		// WEAKLY_CANONICAL – resolves existing symbolic links, tolerates non-existent path components
		// CANONICAL        – fully canonical form, resolves symbolic links, requires all path components to exist
		static Utf8Path Normalize(const Utf8Path& par_path, NormalizeMode par_normalize_mode, std::error_code& par_ec);

		// Convert a path to canonical form
		// par_normalize_mode:
		// PURELY_LEXICAL   – purely lexical normalization (string-based only, does not access the filesystem)
		// WEAKLY_CANONICAL – resolves existing symbolic links, tolerates non-existent path components
		// CANONICAL        – fully canonical form, resolves symbolic links, requires all path components to exist
		static Utf8Path Normalize(const Utf8Path& par_path, NormalizeMode par_normalize_mode);

		// =========================
		// Information about the path
		// =========================

		// File name (basename)
		Utf8Path GetFileName() const;

		// File extension in UTF-8
		std::string GetFileExtension(bool withDot = true) const;

		// Parent directory
		Utf8Path GetParentDirectory() const;

		// =========================
		// Checks
		// =========================

		// Is exists path?
		bool IsExists() const;

		// Is the path a directory?
		bool IsDirectory() const;

		// Is the path a regular file?
		bool IsFile() const;

		// Is the path a symlink?
		bool IsSymlink() const;

		// =========================
		// Control
		// =========================

		// Create directories (including intermediate ones)
		std::error_code CreateDirectories() const;

		// Delete a file or empty directory
		std::error_code Remove() const;

		// Recursively delete a directory with its contents
		std::error_code RemoveAll() const;

		// Copy file/folder
		std::error_code CopyTo(const Utf8Path& par_dest, bool par_overwrite = true) const;

		// Move (rename)
		std::error_code MoveTo(const Utf8Path& par_dest, bool par_overwrite = true) const;

		// =========================
		// Overloading comparison operators
		// =========================

		// --- Basic Utf8Path <-> Utf8Path ---

		friend inline bool operator==(const Utf8Path& lhs, const Utf8Path& rhs) noexcept;
		friend inline bool operator<(const Utf8Path& lhs, const Utf8Path& rhs) noexcept;

		// --- Primary template operators (==, <) for both directions ---

		// ==
		template <typename T>
		friend inline bool operator==(const Utf8Path& lhs, const T& rhs) noexcept;
		template <typename T>
		friend inline bool operator==(const T& lhs, const Utf8Path& rhs) noexcept;

		// <
		template <typename T>
		friend inline bool operator<(const Utf8Path& lhs, const T& rhs) noexcept;
		template <typename T>
		friend inline bool operator<(const T& lhs, const Utf8Path& rhs) noexcept;

		// --- Secondary template operators (!=, >, <=, >=) ---

		// !=
		friend inline bool operator!=(const Utf8Path& lhs, const Utf8Path& rhs) noexcept;
		template <typename T>
		friend inline bool operator!=(const Utf8Path& lhs, const T& rhs) noexcept;
		template <typename T>
		friend inline bool operator!=(const T& lhs, const Utf8Path& rhs) noexcept;

		// >
		friend inline bool operator>(const Utf8Path& lhs, const Utf8Path& rhs) noexcept;
		template <typename T>
		friend inline bool operator>(const Utf8Path& lhs, const T& rhs) noexcept;
		template <typename T>
		friend inline bool operator>(const T& lhs, const Utf8Path& rhs) noexcept;

		// <=
		friend inline bool operator<=(const Utf8Path& lhs, const Utf8Path& rhs) noexcept;
		template <typename T>
		friend inline bool operator<=(const Utf8Path& lhs, const T& rhs) noexcept;
		template <typename T>
		friend inline bool operator<=(const T& lhs, const Utf8Path& rhs) noexcept;

		// >=
		friend inline bool operator>=(const Utf8Path& lhs, const Utf8Path& rhs) noexcept;
		template <typename T>
		friend inline bool operator>=(const Utf8Path& lhs, const T& rhs) noexcept;
		template <typename T>
		friend inline bool operator>=(const T& lhs, const Utf8Path& rhs) noexcept;

	private:
		// path (always stored in UTF-8)
		std::string m_path;
		// set using the "SetExecutablePath()" function
		// after this, it will always return from the "GetExecutablePath_()" function
		static Utf8Path m_executablePath;
		// automatically set to "true" after calling the "SetExecutablePath()" function
		// so that calling the "GetExecutablePath_()" function always returns the "m_executablePath" variable
		static std::atomic<bool> m_useInjectedExecutablePath;
	};

	// Helper class for storing basic path information
	class PathInfo
	{
	public:
		PathInfo(const std::filesystem::path& p)
			: m_path_original(utf8path::Utf8Path(p)), m_isFile(false), m_isDirectory(false), m_isSymlink(false)
		{
			std::filesystem::path p_c = std::filesystem::weakly_canonical(p, m_ec_c);
			auto status = std::filesystem::status(p_c, m_ec_s);
			m_isFile = std::filesystem::is_regular_file(status);
			m_isDirectory = std::filesystem::is_directory(status);
			m_isSymlink = std::filesystem::is_symlink(status);

			std::filesystem::path p_p = p_c.parent_path();
			m_parent_path_canonical = utf8path::Utf8Path(p_p);
			m_relative_path_from_parent = utf8path::Utf8Path(p_c.lexically_relative(p_p));
		}

		PathInfo(const utf8path::Utf8Path& p)
			: m_path_original(p), m_isFile(false), m_isDirectory(false), m_isSymlink(false)
		{
			std::filesystem::path fp = m_path_original.ToPath();
			std::filesystem::path p_c = std::filesystem::weakly_canonical(fp, m_ec_c);
			auto status = std::filesystem::status(p_c, m_ec_s);
			m_isFile = std::filesystem::is_regular_file(status);
			m_isDirectory = std::filesystem::is_directory(status);
			m_isSymlink = std::filesystem::is_symlink(status);

			std::filesystem::path p_p = p_c.parent_path();
			m_parent_path_canonical = utf8path::Utf8Path(p_p);
			m_relative_path_from_parent = utf8path::Utf8Path(p_c.lexically_relative(p_p));
		}

		bool IsValid() const
		{
			return !m_ec_c && !m_ec_s;
		}

		std::string GetErrorMessage() const
		{
			if (IsValid())
			{
				return "Success";
			}

			if (m_ec_c)
			{
				return "Canonical error: " + m_ec_c.message();
			}

			if (m_ec_s)
			{
				return "Status error: " + m_ec_s.message();
			}

			return "Unknown error";
		}

	public:
		// original path
		utf8path::Utf8Path m_path_original;
		// parent directory of a weakly canonical absolute path
		utf8path::Utf8Path m_parent_path_canonical;
		// relative path from m_parent_path_canonical
		utf8path::Utf8Path m_relative_path_from_parent;
		// error_code returned by std::filesystem::status()
		std::error_code m_ec_s;
		// error_code returned by std::filesystem::weakly_canonical()
		std::error_code m_ec_c;
		bool m_isFile;
		bool m_isDirectory;
		bool m_isSymlink;
	};

	// PathInfo comparator in ascending order
	inline bool PathInfoComparatorAscending(const utf8path::PathInfo& a, const utf8path::PathInfo& b)
	{
		if (a.m_parent_path_canonical == b.m_parent_path_canonical)
		{
			if (a.m_isFile && !b.m_isFile) return true;
			else if (!a.m_isFile && b.m_isFile) return false;
			else if (a.m_isDirectory && !b.m_isDirectory) return true;
			else if (!a.m_isDirectory && b.m_isDirectory) return false;
			else if (a.m_isSymlink && !b.m_isSymlink) return true;
			else if (!a.m_isSymlink && b.m_isSymlink) return false;
			else return a.m_relative_path_from_parent < b.m_relative_path_from_parent;
		}
		return a.m_parent_path_canonical < b.m_parent_path_canonical;
	}

	// PathInfo comparator in descending order
	inline bool PathInfoComparatorDescending(const utf8path::PathInfo& a, const utf8path::PathInfo& b)
	{
		if (a.m_parent_path_canonical == b.m_parent_path_canonical)
		{
			if (a.m_isFile && !b.m_isFile) return false;
			else if (!a.m_isFile && b.m_isFile) return true;
			else if (a.m_isDirectory && !b.m_isDirectory) return false;
			else if (!a.m_isDirectory && b.m_isDirectory) return true;
			else if (a.m_isSymlink && !b.m_isSymlink) return false;
			else if (!a.m_isSymlink && b.m_isSymlink) return true;
			else return a.m_relative_path_from_parent > b.m_relative_path_from_parent;
		}
		return a.m_parent_path_canonical > b.m_parent_path_canonical;
	}

	enum class PathInfoComparator : int
	{
		Ascending = 0,
		Descending
	};

	inline void SortPaths(std::vector<utf8path::PathInfo>& paths, utf8path::PathInfoComparator comparator)
	{
		if (comparator == utf8path::PathInfoComparator::Ascending)
		{
			std::sort(paths.begin(), paths.end(), utf8path::PathInfoComparatorAscending);
		}
		else if (comparator == utf8path::PathInfoComparator::Descending)
		{
			std::sort(paths.begin(), paths.end(), utf8path::PathInfoComparatorDescending);
		}
	}

	inline void SortPaths(std::vector<utf8path::Utf8Path>& paths, utf8path::PathInfoComparator comparator)
	{
		std::vector<utf8path::PathInfo> p;
		p.reserve(paths.size());

		for (auto& it : paths)
		{
			p.emplace_back(it);
		}

		utf8path::SortPaths(p, comparator);

		for (size_t i = 0; i < p.size(); ++i)
		{
			paths[i].Swap(p[i].m_path_original);
		}
	}

	// Remove duplicates
	// Note: The list of paths must be pre-sorted
	// For example, using the SortPaths() function
	inline void UniquePaths(std::vector<utf8path::Utf8Path>& paths)
	{
		auto it = std::unique(paths.begin(), paths.end(),
			[](const utf8path::Utf8Path& a, const utf8path::Utf8Path& b) {
			return a == b;
		});

		paths.erase(it, paths.end());
	}
}

//
#include "utf8path.tpp"

// Hash function for unordered_set
namespace std
{
	template<>
	struct hash<utf8path::Utf8Path>
	{
		std::size_t operator()(const utf8path::Utf8Path& path) const noexcept
		{
			return std::hash<std::string>{}(path.GetString());
		}
	};
}

#endif // !UTF8PATH_H
