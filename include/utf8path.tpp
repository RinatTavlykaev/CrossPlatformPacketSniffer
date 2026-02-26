inline bool utf8path::operator==(const Utf8Path& lhs, const Utf8Path& rhs) noexcept
{
	return lhs.m_path == rhs.m_path;
}

inline bool utf8path::operator<(const Utf8Path& lhs, const Utf8Path& rhs) noexcept
{
	return lhs.m_path < rhs.m_path;
}

template<typename T>
inline bool utf8path::operator==(const Utf8Path& lhs, const T& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return lhs.m_path == std::string(rhs);
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

template<typename T>
inline bool utf8path::operator==(const T& lhs, const Utf8Path& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return std::string(lhs) == rhs.m_path;
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

template<typename T>
inline bool utf8path::operator<(const Utf8Path& lhs, const T& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return lhs.m_path < std::string(rhs);
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

template<typename T>
inline bool utf8path::operator<(const T& lhs, const Utf8Path& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return std::string(lhs) < rhs.m_path;
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

inline bool utf8path::operator!=(const Utf8Path& lhs, const Utf8Path& rhs) noexcept
{
	return !(lhs == rhs);
}

template<typename T>
inline bool utf8path::operator!=(const Utf8Path& lhs, const T& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return !(lhs == rhs);
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

template<typename T>
inline bool utf8path::operator!=(const T& lhs, const Utf8Path& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return !(lhs == rhs);
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

inline bool utf8path::operator>(const Utf8Path& lhs, const Utf8Path& rhs) noexcept
{
	return rhs < lhs;
}

template<typename T>
inline bool utf8path::operator>(const Utf8Path& lhs, const T& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return rhs < lhs;
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

template<typename T>
inline bool utf8path::operator>(const T& lhs, const Utf8Path& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return rhs < lhs;
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

inline bool utf8path::operator<=(const Utf8Path& lhs, const Utf8Path& rhs) noexcept
{
	return !(rhs < lhs);
}

template<typename T>
inline bool utf8path::operator<=(const Utf8Path& lhs, const T& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return !(rhs < lhs);
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

template<typename T>
inline bool utf8path::operator<=(const T& lhs, const Utf8Path& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return !(rhs < lhs);
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

inline bool utf8path::operator>=(const Utf8Path& lhs, const Utf8Path& rhs) noexcept
{
	return !(lhs < rhs);
}

template<typename T>
inline bool utf8path::operator>=(const Utf8Path& lhs, const T& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return !(lhs < rhs);
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}

template<typename T>
inline bool utf8path::operator>=(const T& lhs, const Utf8Path& rhs) noexcept
{
	if constexpr (std::is_convertible_v<T, std::string>)
	{
		return !(lhs < rhs);
	}
	else
	{
		static_assert(std::is_convertible_v<T, std::string>, "The argument must be convertible to std::string");
	}
}
