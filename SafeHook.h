#pragma once

#if !defined(SAFEHOOK_H)
#define SAFEHOOK_H

#if !defined(__cplusplus) // it has no sense to include this as primarily it is C++
	#error "SafeHook requires C++ compilation (use a .cpp suffix)"
#endif

#if defined(_MSC_VER)
	#include <Windows.h>
#elif defined(__MINGW32__)
	#include <windows.h>
#else
	#error "No support for this one. Targetting Windows only."
#endif

// Controls exception handling.
// If you disable exceptions, then you're on your own, and expect the code to crash
#if !defined(SAFEHOOK_NO_EXCEPTIONS)
	#define SAFEHOOK_NO_EXCEPTIONS 0
#endif

#if !defined(SAFEHOOK_TEST)
	#define SAFEHOOK_TEST 0
#endif

#if !defined(SAFEHOOK_DEBUG)
	#define SAFEHOOK_DEBUG 0
#endif

#if SAFEHOOK_DEBUG
	#define SAFEHOOK_DB_BREAK() __debugbreak()
#else
	#define SAFEHOOK_DB_BREAK()
#endif

#if defined(_M_X64) || defined(__x86_64__) || defined(__amd64__)
	#define SAFEHOOK_X64 1
	#define SAFEHOOK_X86 0
	#define SAFEHOOK_BY_ARCH(x86, x64) x64
#else
	#define SAFEHOOK_X86 1
	#define SAFEHOOK_X64 0
	#define SAFEHOOK_BY_ARCH(x86, x64) x86
#endif

#if defined(_MSC_VER)
	#define SAFEHOOK_FORCEINLINE __forceinline
	#define SAFEHOOK_NOINLINE __declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
	#define SAFEHOOK_FORCEINLINE inline __attribute__((always_inline))
	#define SAFEHOOK_NOINLINE __attribute__((noinline))
#else
	#define SAFEHOOK_FORCEINLINE inline
	#define SAFEHOOK_NOINLINE
#endif

#if defined(_MSC_VER)
	#define ALIGNAS(x) __declspec(align(x))
#elif defined(__GNUC__) || defined(__clang__)
	#define ALIGNAS(x) __attribute__((aligned(x)))
#else
	#define ALIGNAS(x)
#endif

#if SAFEHOOK_X64
	#include "hde/hde64.h"
#else
	#include "hde/hde32.h"
#endif

#include <assert.h>
#include <new>
#include <stdio.h>
#include <Psapi.h>
#include <ProcessSnapshot.h>
#include <processthreadsapi.h>
#include <TlHelp32.h>
#include <initializer_list>
#include <share.h>
#include <immintrin.h>
#include <isa_availability.h>

#pragma warning(error : 4996) // 'function': was declared deprecated

// The credit for MidAsmHook hook bytes goes to DarkByte

#pragma section(".text")

#if SAFEHOOK_X64
	typedef hde64s hde_s;
	#define HDE_DISASM(ptr, disasm) hde64_disasm(ptr, disasm)
#else
	typedef hde32s hde_s;
	#define HDE_DISASM(ptr, disasm) hde32_disasm(ptr, disasm)
#endif

namespace SafeHook
{
#if SAFEHOOK_X64
	static inline unsigned char asm_data[] =
	{
		0x9C,											// pushfq
		0x50,											// push rax
		0x48, 0x89, 0xE0,								// mov rax, rsp
		0x48, 0x83, 0xE4, 0xF0,							// and rsp, 0xFFFFFFFFFFFFFFF0
		0x48, 0x81, 0xEC, 0xA0, 0x02, 0x00, 0x00,		// sub rsp, 0x2A0
		0x0F, 0xAE, 0x44, 0x24, 0x20,					// fxsave [rsp + 0x20]
		0x48, 0x89, 0x9C, 0x24, 0x20, 0x02, 0x00, 0x00, // mov [rsp + 0x220], rbx
		0x48, 0x89, 0x8C, 0x24, 0x28, 0x02, 0x00, 0x00, // mov [rsp + 0x228], rcx
		0x48, 0x89, 0x94, 0x24, 0x30, 0x02, 0x00, 0x00, // mov [rsp + 0x230], rdx
		0x48, 0x89, 0xB4, 0x24, 0x38, 0x02, 0x00, 0x00, // mov [rsp + 0x238], rsi
		0x48, 0x89, 0xBC, 0x24, 0x40, 0x02, 0x00, 0x00, // mov [rsp + 0x240], rdi 
		0x48, 0x89, 0x84, 0x24, 0x48, 0x02, 0x00, 0x00, // mov [rsp + 0x248], rax
		0x48, 0x89, 0xAC, 0x24, 0x50, 0x02, 0x00, 0x00, // mov [rsp + 0x250], rbp
		0x4C, 0x89, 0x84, 0x24, 0x58, 0x02, 0x00, 0x00, // mov [rsp + 0x258], r8
		0x4C, 0x89, 0x8C, 0x24, 0x60, 0x02, 0x00, 0x00, // mov [rsp + 0x260], r9
		0x4C, 0x89, 0x94, 0x24, 0x68, 0x02, 0x00, 0x00, // mov [rsp + 0x268], r10
		0x4C, 0x89, 0x9C, 0x24, 0x70, 0x02, 0x00, 0x00, // mov [rsp + 0x270], r11
		0x4C, 0x89, 0xA4, 0x24, 0x78, 0x02, 0x00, 0x00, // mov [rsp + 0x278], r12
		0x4C, 0x89, 0xAC, 0x24, 0x80, 0x02, 0x00, 0x00, // mov [rsp + 0x280], r13
		0x4C, 0x89, 0xB4, 0x24, 0x88, 0x02, 0x00, 0x00, // mov [rsp + 0x288], r14
		0x4C, 0x89, 0xBC, 0x24, 0x90, 0x02, 0x00, 0x00, // mov [rsp + 0x290], r15
		0x48, 0x8D, 0x4C, 0x24, 0x20,					// lea rcx, [rsp + 0x20]
		0xE8, 0x80, 0x00, 0x00, 0x00,					// call $+0x80
		0x4C, 0x8B, 0xBC, 0x24, 0x90, 0x02, 0x00, 0x00, // mov r15, [rsp + 0x290]
		0x4C, 0x8B, 0xB4, 0x24, 0x88, 0x02, 0x00, 0x00, // mov r14, [rsp + 0x288]
		0x4C, 0x8B, 0xAC, 0x24, 0x80, 0x02, 0x00, 0x00, // mov r13, [rsp + 0x280]
		0x4C, 0x8B, 0xA4, 0x24, 0x78, 0x02, 0x00, 0x00, // mov r12, [rsp + 0x278]
		0x4C, 0x8B, 0x9C, 0x24, 0x70, 0x02, 0x00, 0x00, // mov r11, [rsp + 0x270]
		0x4C, 0x8B, 0x94, 0x24, 0x68, 0x02, 0x00, 0x00, // mov r10, [rsp + 0x268]
		0x4C, 0x8B, 0x8C, 0x24, 0x60, 0x02, 0x00, 0x00, // mov r9, [rsp + 0x260]
		0x4C, 0x8B, 0x84, 0x24, 0x58, 0x02, 0x00, 0x00, // mov r8, [rsp + 0x258]
		0x48, 0x8B, 0xAC, 0x24, 0x50, 0x02, 0x00, 0x00, // mov rbp, [rsp + 0x250]
		0x48, 0x8B, 0xBC, 0x24, 0x40, 0x02, 0x00, 0x00, // mov rdi, [rsp + 0x240]
		0x48, 0x8B, 0xB4, 0x24, 0x38, 0x02, 0x00, 0x00, // mov rsi, [rsp + 0x238]
		0x48, 0x8B, 0x94, 0x24, 0x30, 0x02, 0x00, 0x00, // mov rdx, [rsp + 0x230]
		0x48, 0x8B, 0x8C, 0x24, 0x28, 0x02, 0x00, 0x00, // mov rcx, [rsp + 0x228]
		0x48, 0x8B, 0x9C, 0x24, 0x20, 0x02, 0x00, 0x00, // mov rbx, [rsp + 0x220]
		0x0F, 0xAE, 0x4C, 0x24, 0x20,					// fxrstor [rsp + 0x20]
		0x48, 0x8B, 0xA4, 0x24, 0x48, 0x02, 0x00, 0x00, // mov rsp, [rsp + 0x248]
		0x58,											// pop rax
		0x9D,											// popfq
		0xC3,											// ret
	};

#else
	static inline unsigned char asm_data[] =
	{
		0x9C,									  // pushfd
		0x50,									  // push eax
		0x89, 0xE0,								  // mov eax, esp
		0x83, 0xE4, 0xF0,						  // and esp, 0xFFFFFFF0
		0x81, 0xEC, 0x20, 0x02, 0x00, 0x00,		  // sub esp, 0x220
		0x0F, 0xAE, 0x04, 0x24,					  // fxsave [esp]
		0x89, 0x9C, 0x24, 0x00, 0x02, 0x00, 0x00, // mov [esp + 0x200], ebx
		0x89, 0x8C, 0x24, 0x04, 0x02, 0x00, 0x00, // mov [esp + 0x204], ecx
		0x89, 0x94, 0x24, 0x08, 0x02, 0x00, 0x00, // mov [esp + 0x208], edx
		0x89, 0xB4, 0x24, 0x0C, 0x02, 0x00, 0x00, // mov [esp + 0x20C], esi
		0x89, 0xBC, 0x24, 0x10, 0x02, 0x00, 0x00, // mov [esp + 0x210], edi
		0x89, 0x84, 0x24, 0x14, 0x02, 0x00, 0x00, // mov [esp + 0x214], eax
		0x89, 0xAC, 0x24, 0x18, 0x02, 0x00, 0x00, // mov [esp + 0x218], ebp
		0x89, 0xE0,								  // mov eax, esp
		0x50,									  // push eax
		0xE8, 0x3B, 0x00, 0x00, 0x00,			  // call $+0x3B
		0x83, 0xC4, 0x04,						  // add esp, 4
		0x8B, 0xAC, 0x24, 0x18, 0x02, 0x00, 0x00, // mov ebp, [esp + 0x218]
		0x8B, 0xBC, 0x24, 0x10, 0x02, 0x00, 0x00, // mov edi, [esp + 0x210]
		0x8B, 0xB4, 0x24, 0x0C, 0x02, 0x00, 0x00, // mov esi, [esp + 0x20C]
		0x8B, 0x94, 0x24, 0x08, 0x02, 0x00, 0x00, // mov edx, [esp + 0x208]
		0x8B, 0x8C, 0x24, 0x04, 0x02, 0x00, 0x00, // mov ecx, [esp + 0x204]
		0x8B, 0x9C, 0x24, 0x00, 0x02, 0x00, 0x00, // mov ebx, [esp + 0x200]
		0x0F, 0xAE, 0x0C, 0x24,					  // fxrstor [esp]
		0x8B, 0xA4, 0x24, 0x14, 0x02, 0x00, 0x00, // mov esp, [esp + 0x214]
		0x58,									  // pop eax
		0x9D,									  // popfd
		0xC3									  // ret
	};
#endif

	class String
	{
		char* m_data;
		unsigned int m_length : 16;
		unsigned int m_capacity : 16;

		// using compressed version of length and capacity to have less impact on memory usage, but also limits to the 65535 characters, should be enough

		void freeString()
		{
			if (m_data)
			{
				delete[] m_data;
				m_data = nullptr;
			}
		}

		void allocateString(size_t capacity)
		{
			m_data = new char[capacity];
			m_capacity = capacity;
		}

		void reallocateString(size_t newCapacity)
		{
			if (newCapacity <= m_capacity)
				return;

			char* oldData = m_data;
			allocateString(newCapacity);
			if (oldData)
			{
				memcpy(m_data, oldData, m_length);
				delete[] oldData;
			}
		}
	public:
		String() : m_data(nullptr), m_length(0), m_capacity(0) {}
		String(const char* str) : m_data(nullptr), m_length(0), m_capacity(0)
		{
			if (str)
			{
				m_length = (unsigned int)strlen(str);
				reallocateString(m_length + 1);
				memcpy(m_data, str, m_length);
				m_data[m_length] = '\0';
			}
		}

		String(char f, size_t length) : m_data(nullptr), m_length((unsigned int)length), m_capacity(0)
		{
			reallocateString(length + 1);
			memset(m_data, f, length);
			m_data[length] = '\0';
		}

		String(const char* str, size_t length) : m_data(nullptr), m_length((unsigned int)length), m_capacity(0)
		{
			reallocateString(length + 1);
			memcpy(m_data, str, length);
			m_data[length] = '\0';
		}

		String(const String& other) : m_data(nullptr), m_length(other.m_length), m_capacity(0)
		{
			if (other.m_data && m_length > 0)
			{
				reallocateString(m_length + 1);
				memcpy(m_data, other.m_data, m_length);
				m_data[m_length] = '\0';
			}
		}

		String(String&& other) noexcept : m_data(other.m_data), m_length(other.m_length), m_capacity(other.m_capacity)
		{
			other.m_data = nullptr;
			other.m_length = 0;
			other.m_capacity = 0;
		}

		~String()
		{
			freeString();
			m_length = 0;
			m_capacity = 0;
		}

		String& operator=(const char* str)
		{
			freeString();
			m_length = 0;
			m_capacity = 0;
			if (str)
			{
				m_length = (unsigned int)strlen(str);
				reallocateString(m_length + 1);
				memcpy(m_data, str, m_length);
				m_data[m_length] = '\0';
			}
			return *this;
		}

		String& operator=(const String& other)
		{
			if (this != &other)
			{
				freeString();
				m_length = other.m_length;
				m_capacity = 0;
				if (other.m_data && m_length > 0)
				{
					reallocateString(m_length + 1);
					memcpy(m_data, other.m_data, m_length);
					m_data[m_length] = '\0';
				}
			}
			return *this;
		}

		String& operator=(String&& other) noexcept
		{
			if (this != &other)
			{
				freeString();

				m_data = other.m_data;
				m_length = other.m_length;
				m_capacity = other.m_capacity;

				other.m_data = nullptr;
				other.m_length = 0;
				other.m_capacity = 0;
			}
			return *this;
		}

		void append(const char* str, size_t length)
		{
			size_t newLength = m_length + length;

			reallocateString(newLength + 1);
			memcpy(m_data + m_length, str, length);

			m_length = (unsigned int)newLength;
			m_data[m_length] = '\0';
		}

		void append(const char* str)
		{
			append(str, strlen(str));
		}

		void append(const String& other)
		{
			append(other.m_data, other.m_length);
		}

		String& operator+=(const char* str)
		{
			append(str);
			return *this;
		}

		String& operator+=(const String& other)
		{
			append(other);
			return *this;
		}

		String& operator+=(char c)
		{
			append(&c, 1);
			return *this;
		}

		String operator+(const char* str) const
		{
			String result(*this);
			result.append(str);
			return result;
		}

		String operator+(const String& other) const
		{
			String result(*this);
			result.append(other);
			return result;
		}
		
		String operator+(char c) const
		{
			String result(*this);
			result.append(&c, 1);
			return result;
		}

		String operator/(const char* str) const
		{
			String result(*this);
			result.append("\\"); // Append a backslash before the new string
			result.append(str);
			return result;
		}

		String& operator/=(const char* str)
		{
			append("\\"); // Append a backslash before the new string
			append(str);
			return *this;
		}

		const char* c_str() const { return m_data ? m_data : ""; }
		char* data() { return m_data; }
		size_t length() const { return m_length; }
		size_t capacity() const { return m_capacity; }
		bool empty() const { return m_length == 0; }

		void clear()
		{
			freeString();
			m_length = 0;
			m_capacity = 0;
		}
		
		void reserve(size_t newCapacity)
		{
			if (newCapacity > m_capacity)
			{
				reallocateString(newCapacity);
			}
		}

		void resize(size_t newLength)
		{
			if (newLength > m_capacity)
			{
				reallocateString(newLength + 1);
			}
			m_length = (unsigned int)newLength;
			if (m_data)
				m_data[m_length] = '\0';
		}

		void shrink_to_fit()
		{
			if (m_length == 0)
			{
				freeString();
				m_capacity = 0;
			}
			else if (m_length + 1 < m_capacity)
			{
				char* oldData = m_data;
				allocateString(m_length + 1);
				if (oldData)
				{
					memcpy(m_data, oldData, m_length);
					delete[] oldData;
				}
				m_data[m_length] = '\0';
			}
		}

		void remove(size_t pos, size_t count)
		{
			if (pos >= m_length)
				return;

			if (pos + count > m_length)
				count = m_length - pos;

			memmove(m_data + pos, m_data + pos + count, m_length - (pos + count));
			m_length -= (unsigned int)count;
			m_data[m_length] = '\0';
		}

		void insert(size_t pos, const char* str, size_t length)
		{
			if (pos > m_length)
				pos = m_length;

			size_t newLength = m_length + length;
			reallocateString(newLength + 1);

			memmove(m_data + pos + length, m_data + pos, m_length - pos);
			memcpy(m_data + pos, str, length);

			m_length = (unsigned int)newLength;
			m_data[m_length] = '\0';
		}

		void insert(size_t pos, const char* str)
		{
			insert(pos, str, strlen(str));
		}

		void push_back(char c)
		{
			append(&c, 1);
		}

		void pop_back()
		{
			if (m_length > 0)
			{
				--m_length;
				if (m_data)
					m_data[m_length] = '\0';
			}
		}

		void swap(String& other)
		{
			std::swap(m_data, other.m_data);
			unsigned int tempLength = m_length;
			m_length = other.m_length;
			other.m_length = tempLength;

			unsigned int tempCapacity = m_capacity;
			m_capacity = other.m_capacity;
			other.m_capacity = tempCapacity;
		}

		// Returns -1 if not found
		size_t find(const char* str, size_t pos = 0) const
		{
			if (!str || !m_data || pos >= m_length)
				return (size_t)-1;

			size_t strLen = strlen(str);
			if (strLen == 0)
				return pos;
			if (strLen > m_length - pos)
				return (size_t)-1;

			size_t limit = m_length - strLen;
			for (size_t i = pos; i <= limit; ++i)
			{
				bool found = true;
				for (size_t j = 0; j < strLen; ++j)
				{
					if (tolower((unsigned char)str[j]) != tolower((unsigned char)m_data[i + j]))
					{
						found = false;
						break;
					}
				}
				if (found)
					return i;
			}

			return (size_t)-1;
		}

		int format(const char* fmt, ...)
		{
			va_list args;
			va_start(args, fmt);

			int result = format(fmt, args);

			va_end(args);

			return result;
		}

		int format(const char* fmt, va_list args)
		{
			int length = _vscprintf(fmt, args);
			if (length < 0)
				return -1;

			resize(length);

			return vsnprintf_s(m_data, m_capacity, m_length, fmt, args);
		}

		void toLower()
		{
			for (size_t i = 0; i < m_length; ++i)
			{
				m_data[i] = (char)tolower(m_data[i]);
			}
		}

		void toUpper()
		{
			for (size_t i = 0; i < m_length; ++i)
			{
				m_data[i] = (char)toupper(m_data[i]);
			}
		}

		String substr(size_t pos, size_t count) const
		{
			if (pos >= m_length)
				return String();

			if (pos + count > m_length)
				count = m_length - pos;

			return String(m_data + pos, count);
		}

		String substr(size_t pos) const
		{
			if (pos >= m_length)
				return String();

			return String(m_data + pos, m_length - pos);
		}

		bool operator==(const String& other) const
		{
			if (m_length != other.m_length)
				return false;

			return _stricmp(c_str(), other.c_str()) == 0;
		}

		bool operator==(const char* str) const
		{
			if (!str)
				return false;

			return _stricmp(c_str(), str) == 0;
		}

		bool operator!=(const String& other) const
		{
			return !(*this == other);
		}

		bool operator!=(const char* str) const
		{
			return !(*this == str);
		}
	};

#if SAFEHOOK_NO_EXCEPTIONS
	class Exception
	{
	public:
		Exception() = default;
		Exception(const char* msg, const char* file, unsigned int line) {};
		Exception(const Exception&) = default;
		Exception(Exception&&) noexcept = default;

		~Exception() = default;

		Exception& operator=(const Exception& other) = default;
		Exception& operator=(Exception&& other) noexcept = default;

		const char* what() const { return ""; }
		int line() const { return -1; }
		const char* file() const { return ""; }

		void DoFormat(const char* fmt, ...) {}
	};
#else
	class Exception
	{
		String m_msg;
		const char* m_file;
		unsigned int m_line;

		void CopyFrom(const Exception& other)
		{
			m_msg = other.m_msg;
			m_file = other.m_file;
			m_line = other.m_line;
		}

		void MoveFrom(Exception&& other) noexcept
		{
			m_file = other.m_file;
			m_line = other.m_line;
			m_msg = std::move(other.m_msg);

			other.m_file = nullptr;
			other.m_line = 0;
			other.m_msg.clear();
		}

		void MoveFrom(Exception& other) noexcept
		{
			m_line = other.m_line;
			m_msg = std::move(other.m_msg);
			m_file = other.m_file;

			other.m_line = 0;
			other.m_msg.clear();
			other.m_file = nullptr;
		}

		void FormatMsg(const char* fmt, va_list va)
		{
			m_msg.format(fmt, va);
		}

	public:
		Exception(const char* msg, const char* file, unsigned int line) : m_line(line), m_file(file), m_msg(msg) {}

		Exception(const Exception& other)
		{
			CopyFrom(other);
		}

		Exception(Exception&& other) noexcept
		{
			MoveFrom(std::move(other));
		}

		~Exception()
		{
			m_line = 0;
			m_file = nullptr;
		}

		Exception& operator=(const Exception& other)
		{
			if (this != &other)
			{
				CopyFrom(other);
			}
			return *this;
		}

		Exception& operator=(Exception&& other) noexcept
		{
			if (this != &other)
			{
				MoveFrom(std::move(other));
			}
			return *this;
		}

		const char* what() const { return m_msg.c_str(); }
		int line() const { return m_line; }
		const char* file() const { return m_file ? m_file : ""; }

		static inline char ExceptionBuffer[512];

		void DoFormat(const char* format, ...)
		{
			va_list va;
			va_start(va, format);

			FormatMsg(format, va);

			va_end(va);
		}
	};
#endif

#if SAFEHOOK_NO_EXCEPTIONS
	inline void ReportException(const Exception& e) {}
	inline void SilentReport(const char* fmt, ...) {}
#else
	inline void ReportException(const Exception& e)
	{
		Exception::ExceptionBuffer[0] = 0;
		sprintf_s(Exception::ExceptionBuffer, "SafeHook Exception in %s: %s (line %d)\n", e.file(), e.what(), e.line());
		MessageBoxA(nullptr, Exception::ExceptionBuffer, "SafeHook", MB_ICONERROR | MB_OK);

		OutputDebugStringA(Exception::ExceptionBuffer);
	}

	inline void SilentReport(const char* fmt, ...)
	{
		va_list va;
		va_start(va, fmt);

		memset(Exception::ExceptionBuffer, 0, sizeof(Exception::ExceptionBuffer));

		vsprintf_s(Exception::ExceptionBuffer, fmt, va);

		OutputDebugStringA(Exception::ExceptionBuffer);

		va_end(va);
	}
#endif

#if SAFEHOOK_NO_EXCEPTIONS
#define SAFEHOOK_THROW(msg) \
		do                      \
		{                       \
			SAFEHOOK_DB_BREAK();\
			std::abort();       \
		} while (0)
#define SAFEHOOK_THROW_FORMAT(msg, ...) \
		do                                  \
		{                                   \
			SAFEHOOK_DB_BREAK();			\
			std::abort();                   \
		} while (0)
#define SAFEHOOK_REPORT_HERE(msg, ...) \
		do                                 \
		{                                  \
			SAFEHOOK_DB_BREAK();			\
			std::abort();                  \
		} while (0)
#define SAFEHOOK_CATCH(e) \
		catch (const SafeHook::Exception &e) { SAFEHOOK_DB_BREAK(); std::abort(); }
#define SAFEHOOK_CATCH_RET(e)            \
		catch (const SafeHook::Exception &e) \
		{                                    \
			SAFEHOOK_DB_BREAK();			\
			std::abort();                    \
			return;                          \
		}
#else
#define SAFEHOOK_THROW(msg) throw SafeHook::Exception(msg, __FILE__, __LINE__)
#define SAFEHOOK_THROW_FORMAT(msg, ...)                          \
		do                                                           \
		{                                                            \
			SafeHook::Exception except(nullptr, __FILE__, __LINE__); \
			except.DoFormat(msg, __VA_ARGS__);                       \
			throw except;                                            \
		} while (0)
	// Also reports function where the exception was thrown, and the line number
#define SAFEHOOK_REPORT_HERE(msg, ...) SAFEHOOK_THROW_FORMAT(__FUNCTION__ ": " msg, __VA_ARGS__)
#define SAFEHOOK_CATCH(e) \
		catch (const SafeHook::Exception &e) { SafeHook::ReportException(e); }
#define SAFEHOOK_CATCH_RET(e)            \
		catch (const SafeHook::Exception &e) \
		{                                    \
			SafeHook::ReportException(e);    \
			return;                          \
		}
#endif
#if defined(_WIN32)
	#define SAFEHOOK_SAFE_OP(x) \
		do \
		{ \
			__try { x } \
			__except (EXCEPTION_EXECUTE_HANDLER) { SafeHook::SilentReport("SEH Hardware-Exception was thrown at %s, in %s (line: %d)\n", __FUNCTION__, __FILE__, __LINE__); } \
		} while (0)
#else
	#define SAFEHOOK_SAFE_OP(x) x
#endif

#define CHECK_ERROR(disasm)                           \
	if (disasm.flags & F_ERROR)                       \
	{                                                 \
		if (disasm.flags & F_ERROR_LENGTH)            \
			SAFEHOOK_THROW("Disasm: Length Error!");  \
		else if (disasm.flags & F_ERROR_OPCODE)       \
			SAFEHOOK_THROW("Disasm: Opcode Error!");  \
		else if (disasm.flags & F_ERROR_OPERAND)      \
			SAFEHOOK_THROW("Disasm: Operand Error!"); \
		else if (disasm.flags & F_ERROR_LOCK)         \
			SAFEHOOK_THROW("Disasm: Lock Error!");    \
		else                                          \
			SAFEHOOK_THROW("Disasm: Unknown Error!"); \
	}

	inline size_t align(size_t length, size_t alignment)
	{
		return (length + alignment - 1) & ~(alignment - 1);
	}

	inline size_t getAllocationGranularity()
	{
		SYSTEM_INFO sysInfo;
		GetSystemInfo(&sysInfo);

		return sysInfo.dwAllocationGranularity;
	}

#if SAFEHOOK_X86
	inline constexpr size_t g_JmpInstructionSize = 5;
#else
	inline constexpr size_t g_JmpInstructionSize = 14; // 14 bytes for the mov rax, imm64 + jmp rax instructions
#endif
	inline constexpr size_t g_RelativeJmpInstructionSize = 5;

	class SafeAddress;

	inline bool CheckValidAddress(SafeAddress x);

	class SafeAddress
	{
		uintptr_t m_address;

	public:
		constexpr SafeAddress() : m_address(0) {}
		constexpr SafeAddress(uintptr_t address) : m_address(address) {}
		constexpr SafeAddress(const void* address) : m_address((uintptr_t)address) {}
		SafeAddress(const char *address);

		const uintptr_t get() const { return m_address; }
		void add(size_t offset) { m_address += offset; }

		void set(uintptr_t address) { m_address = address; }
		void set(const void* address) { m_address = (uintptr_t)address; }

		uintptr_t operator+(size_t offset) const { return m_address + offset; }
		uintptr_t operator-(size_t offset) const { return m_address - offset; }
		uintptr_t operator-(const SafeAddress& other) const { return m_address - other.m_address; }
		uintptr_t operator+(const SafeAddress& other) const { return m_address + other.m_address; }

		SafeAddress& operator+=(size_t offset)
		{
			m_address += offset;
			return *this;
		}
		SafeAddress& operator-=(size_t offset)
		{
			m_address -= offset;
			return *this;
		}
		SafeAddress& operator+=(const SafeAddress& other)
		{
			m_address += other.m_address;
			return *this;
		}
		SafeAddress& operator-=(const SafeAddress& other)
		{
			m_address -= other.m_address;
			return *this;
		}

		SafeAddress& operator=(const uintptr_t& address)
		{
			m_address = address;
			return *this;
		}
		SafeAddress& operator=(const void* address)
		{
			m_address = (uintptr_t)address;
			return *this;
		}
		SafeAddress& operator=(const SafeAddress& other)
		{
			m_address = other.m_address;
			return *this;
		}

		bool operator==(const SafeAddress& other) const { return m_address == other.m_address; }
		bool operator!=(const SafeAddress& other) const { return m_address != other.m_address; }

		bool DistRangeOf(const SafeAddress& to, size_t range) const
		{
			uintptr_t distance = m_address > to.m_address ? m_address - to.m_address : to.m_address - m_address;

			return distance <= range;
		}

		bool IsValid() const { return CheckValidAddress(*this); }
		String to_str();
	};

	inline bool CheckValidAddress(SafeAddress address)
	{
		if (!address.get()) // address == nullptr
			return false;

		MEMORY_BASIC_INFORMATION mbi;
		if (VirtualQuery((LPCVOID)address.get(), &mbi, sizeof(mbi)) == 0)
			return false;

		return (mbi.State == MEM_COMMIT) && ((mbi.Protect & PAGE_NOACCESS) == 0);
	}

	class scoped_slim_lock
	{
		PSRWLOCK m_lock;

	public:
		scoped_slim_lock(PSRWLOCK lock) : m_lock(lock)
		{
			if (m_lock)
				AcquireSRWLockExclusive(m_lock);
		}

		~scoped_slim_lock()
		{
			if (m_lock)
				ReleaseSRWLockExclusive(m_lock);
		}
	};

	class scoped_slim_lock_shared
	{
		PSRWLOCK m_lock;

	public:
		scoped_slim_lock_shared(PSRWLOCK lock) : m_lock(lock)
		{
			if (m_lock)
				AcquireSRWLockShared(m_lock);
		}

		~scoped_slim_lock_shared()
		{
			if (m_lock)
				ReleaseSRWLockShared(m_lock);
		}
	};

	inline SRWLOCK g_slimLock = SRWLOCK_INIT;

	template <typename T>
	class Vector
	{
		T* m_data = nullptr; // first element
		T* m_end = nullptr;	 // allocated end
		T* m_last = nullptr; // last element

		using isPtr = typename std::is_pointer<T>::value_type;

		// Allocates memory for the vector
		// Will potentially grow exponentially if newCapacity is 0
		void reallocate(size_t newCapacity = 0)
		{
			if (!capacity() && !newCapacity)
				newCapacity = 4; // default capacity

			T* oldData = m_data;
			if (!newCapacity)
				newCapacity = capacity() * 2; // doing x^2 growth isn't the best idea, x*2 is better for RAM usage

			size_t sz = size();

			T* newData = static_cast<T*>(::operator new(newCapacity * sizeof(T)));
			if (oldData)
			{
				MoveElems(newData, oldData, sz);
				DestructElems(oldData, oldData + sz);
				::operator delete(oldData);
			}

			m_data = newData;
			m_last = m_data + sz;
			m_end = m_data + newCapacity;
		}

		void destroy()
		{
			if (m_data)
			{
				DestructElems(m_data, m_last);
				::operator delete(m_data);
				m_data = nullptr;
				m_last = nullptr;
				m_end = nullptr;
			}
		}

		void DestructElems(T* begin, T* end)
		{
			if (!isPtr())
			{
				for (T* it = begin; it != end; ++it)
					it->~T();
			}
		}

		void ConstructElems(T* begin, T* end)
		{
			if (!isPtr())
			{
				for (T* it = begin; it != end; ++it)
					new (it) T();
			}
		}

		void ConstructElems(T* begin, T* end, const T& value)
		{
			if (!isPtr())
			{
				for (T* it = begin; it != end; ++it)
					new (it) T(value);
			}
		}

		void CopyElems(T* dest, const T* src, size_t count)
		{
			if (!isPtr())
			{
				for (size_t i = 0; i < count; ++i)
					new (dest + i) T(src[i]);
			}
			else
			{
				memcpy(dest, src, count * sizeof(T));
			}
		}

		void MoveElems(T* dest, T* src, size_t count)
		{
			if (!isPtr())
			{
				for (size_t i = 0; i < count; ++i)
					new (dest + i) T(std::move(src[i]));
			}
			else
			{
				memmove(dest, src, count * sizeof(T));
			}
		}

	public:
		Vector() {}
		Vector(size_t capacity) : m_data(nullptr), m_end(nullptr), m_last(nullptr)
		{
			reallocate(capacity);
		}

		Vector(const Vector& other) : m_data(nullptr), m_end(nullptr), m_last(nullptr)
		{
			reallocate(other.capacity());
			CopyElems(m_data, other.m_data, other.size());
			m_last = m_data + other.size();
		}

		Vector(Vector&& other) noexcept : m_data(other.m_data), m_end(other.m_end), m_last(other.m_last)
		{
			other.m_data = nullptr;
			other.m_end = nullptr;
			other.m_last = nullptr;
		}

		Vector(std::initializer_list<T> init) : m_data(nullptr), m_end(nullptr), m_last(nullptr)
		{
			reallocate(init.size());
			CopyElems(m_data, init.begin(), init.size());
			m_last = m_data + init.size();
		}

		~Vector()
		{
			destroy();
		}

		Vector& operator=(const Vector& other)
		{
			if (this != &other)
			{
				destroy();
				reallocate(other.capacity());
				CopyElems(m_data, other.m_data, other.size());
				m_last = m_data + other.size();
			}
			return *this;
		}

		Vector& operator=(Vector&& other) noexcept
		{
			if (this != &other)
			{
				destroy();
				m_data = other.m_data;
				m_end = other.m_end;
				m_last = other.m_last;

				other.m_data = nullptr;
				other.m_end = nullptr;
				other.m_last = nullptr;
			}
			return *this;
		}

		Vector& operator=(std::initializer_list<T> list)
		{
			destroy();
			reallocate(list.size());
			CopyElems(m_data, list.begin(), list.size());

			m_last = m_data + list.size();
			return *this;
		}

		void clear()
		{
			DestructElems(m_data, m_last);
			m_last = m_data;
		}

		size_t capacity() const { if (!m_end || !m_data) return 0; return m_end - m_data; }
		size_t size() const { if (!m_last || !m_data) return 0; return m_last - m_data; }
		bool empty() const { return size() == 0; }

		void reserve(size_t newCapacity)
		{
			if (newCapacity > capacity())
				reallocate(newCapacity);
		}

		void resize(size_t newSize)
		{
			size_t oldSize = size();
			if (newSize > capacity())
				reallocate(newSize);

			if (newSize > oldSize)
				ConstructElems(m_data + oldSize, m_data + newSize);
			else if (newSize < oldSize)
				DestructElems(m_data + newSize, m_last);

			m_last = m_data + newSize;
		}

		void push_back(const T& value)
		{
			if (size() >= capacity())
				reallocate();

			new (m_last) T(value);
			++m_last;
		}

		void push_back(T&& value)
		{
			if (size() >= capacity())
				reallocate();

			new (m_last) T(std::move(value));

			++m_last;
		}

		void pop_back()
		{
			if (!empty())
			{
				--m_last;
				DestructElems(m_last, m_last + 1);
			}
		}

		void insert(size_t index, const T& value)
		{
			size_t sz = size();
			if (index > sz)
				return;

			if (sz >= capacity())
				reallocate();

			if (index == sz)
			{
				new (m_last) T(value);
			}
			else
			{
				new (m_last) T(std::move(m_data[sz - 1]));
				for (size_t i = sz - 1; i > index; --i)
					m_data[i] = std::move(m_data[i - 1]);
				m_data[index] = value;
			}
			++m_last;
		}

		void insert(size_t index, T&& value)
		{
			size_t sz = size();
			if (index > sz)
				return;

			if (sz >= capacity())
				reallocate();

			if (index == sz)
			{
				new (m_last) T(std::move(value));
			}
			else
			{
				new (m_last) T(std::move(m_data[sz - 1]));
				for (size_t i = sz - 1; i > index; --i)
					m_data[i] = std::move(m_data[i - 1]);
				m_data[index] = std::move(value);
			}
			++m_last;
		}

		void fill(const T& value)
		{
			for (T* it = m_data; it != m_last; ++it)
				*it = value;
		}

		void fill(T&& value)
		{
			for (T* it = m_data; it != m_last; ++it)
				*it = std::move(value);
		}

		void fill(const T& value, size_t count)
		{
			clear();
			if (count > capacity())
				reallocate(count);

			for (size_t i = 0; i < count; ++i)
				new (m_data + i) T(value);

			m_last = m_data + count;
		}

		T* find(const T& value)
		{
			for (T* it = m_data; it != m_last; ++it)
			{
				if (*it == value)
					return it;
			}
			return nullptr;
		}

		template <typename Func>
		T* find_if(Func predicate)
		{
			for (T* it = m_data; it != m_last; ++it)
			{
				if (predicate(*it))
					return it;
			}
			return nullptr;
		}

		template <typename Func>
		void sort_by(Func comparator)
		{
			for (T* i = m_data; i != m_last; ++i)
			{
				for (T* j = i + 1; j != m_last; ++j)
				{
					if (comparator(*j, *i))
					{
						std::swap(*i, *j);
					}
				}
			}
		}

		template <typename Func>
		void for_each(Func func)
		{
			for (T* it = m_data; it != m_last; ++it)
			{
				func(*it);
			}
		}

		void erase(size_t index)
		{
			size_t sz = size();
			if (index >= sz)
				return;

			for (size_t i = index; i + 1 < sz; ++i)
				m_data[i] = std::move(m_data[i + 1]);

			--m_last;
			DestructElems(m_last, m_last + 1);
		}

		void erase(T* element)
		{
			if (element < m_data || element >= m_last)
				return;

			size_t index = element - m_data;
			erase(index);
		}

		T* begin() { return m_data; }
		const T* begin() const { return m_data; }

		T* end() { return m_last; }
		const T* end() const { return m_last; }

		T& operator[](size_t index) { return m_data[index]; }
		const T& operator[](size_t index) const { return m_data[index]; }

		T* data() { return m_data; }
		const T* data() const { return m_data; }
	};

	inline bool EnumerateThreads(Vector<DWORD>& threadIds)
	{
		DWORD curProcessId = GetCurrentProcessId();
		DWORD curThreadId = GetCurrentThreadId();

		HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
		if (hSnapshot == INVALID_HANDLE_VALUE)
			return false;

		THREADENTRY32 te;
		te.dwSize = sizeof(THREADENTRY32);

		if (Thread32First(hSnapshot, &te))
		{
			do
			{
				if (te.th32OwnerProcessID == curProcessId && te.th32ThreadID != curThreadId)
					threadIds.push_back(te.th32ThreadID);

			} while (Thread32Next(hSnapshot, &te));
		}

		CloseHandle(hSnapshot);

		return true;
	}

	inline void SuspendThreads(Vector<DWORD>& threadIds)
	{
		for (int i = (int)threadIds.size() - 1; i >= 0; --i) // reverse iteration to remove elements faster
		{
			DWORD threadId = threadIds[i];
			HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, threadId);
			if (hThread)
			{
				if (SuspendThread(hThread) == -1)
				{
					threadIds.erase(i); // Remove the thread ID from the list if it can't be opened
					CloseHandle(hThread);
					continue;
				}
				CloseHandle(hThread);
			}
			else
			{
				threadIds.erase(i); // Remove the thread ID from the list if it can't be opened
			}
		}
	}

	inline void ResumeThreads(Vector<DWORD>& threadIds)
	{
		for (int i = (int)threadIds.size() - 1; i >= 0; --i)
		{
			DWORD threadId = threadIds[i];
			HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, threadId);
			if (hThread)
			{
				ResumeThread(hThread);
				CloseHandle(hThread);
			}
		}
	}

	inline void RedirectThreads(const Vector<DWORD>& threadIds, SafeAddress target, size_t size, SafeAddress trampoline)
	{
		for (int i = (int)threadIds.size() - 1; i >= 0; --i)
		{
			DWORD threadId = threadIds[i];
			HANDLE hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, threadId);
			if (hThread)
			{
				CONTEXT ctx;
				ctx.ContextFlags = CONTEXT_CONTROL;
				if (GetThreadContext(hThread, &ctx))
				{
#if SAFEHOOK_X64
					uintptr_t& ip = ctx.Rip;
#else
					DWORD& ip = ctx.Eip;
#endif
					// If a thread is suspended mid-prologue, recalculate its instruction pointer offset inside the trampoline
					if (ip >= target.get() && ip < (target + size))
					{
						uintptr_t offset = ip - target.get();
						ip = trampoline + offset;
						SetThreadContext(hThread, &ctx);
					}
				}
				CloseHandle(hThread);
			}
		}
	}

	// Redirects all threads in the current process to a trampoline if they are currently executing inside the target function. Assuming the target function won't be called again after this function is called.
	inline void ThreadRedirect(SafeAddress target, size_t size, SafeAddress trampoline)
	{
		DWORD curThreadId = GetCurrentThreadId();
		DWORD curProcessId = GetCurrentProcessId();

		HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
		if (hSnapshot == INVALID_HANDLE_VALUE)
			SAFEHOOK_THROW("Failed to create thread snapshot!");

		THREADENTRY32 te;
		te.dwSize = sizeof(THREADENTRY32);

		if (Thread32First(hSnapshot, &te))
		{
			do
			{
				if (te.th32OwnerProcessID == curProcessId && te.th32ThreadID != curThreadId)
				{
					HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
					if (hThread)
					{
						SuspendThread(hThread);

						CONTEXT ctx;
						ctx.ContextFlags = CONTEXT_CONTROL;
						if (GetThreadContext(hThread, &ctx))
						{
#if SAFEHOOK_X64
							uintptr_t& ip = ctx.Rip;
#else
							DWORD& ip = ctx.Eip;
#endif
							// If a thread is suspended mid-prologue, recalculate its instruction pointer offset inside the trampoline
							if (ip >= target.get() && ip < (target + size))
							{
								uintptr_t offset = ip - target.get();
								ip = trampoline + offset;
								SetThreadContext(hThread, &ctx);
							}
						}
						ResumeThread(hThread);
						CloseHandle(hThread);
					}
				}
			} while (Thread32Next(hSnapshot, &te));
		}
		CloseHandle(hSnapshot);
	}

	inline unsigned int GetDistanceTypeSize(SafeAddress from, SafeAddress to)
	{
		size_t distance = to.get() > from.get() ? to.get() - from.get() : from.get() - to.get(); // absolute distance
		if (distance <= 0x7F)
			return sizeof(uint8_t);
		else if (distance <= 0x7FFF)
			return sizeof(uint16_t);
		else if (distance <= 0x7FFFFFFF)
			return sizeof(uint32_t);
		else
			return sizeof(uint64_t);
	}

	inline unsigned int GetJmpInstructionSize(SafeAddress from, SafeAddress to)
	{
		size_t size = GetDistanceTypeSize(from, to);
		switch (size)
		{
			case sizeof(uint8_t): // jmp rel8 -> 0xEB ##
				return 2;
			case sizeof(uint16_t): // no use for jmp rel16
			case sizeof(uint32_t): // jmp rel32 -> 0xE9 ## ## ## ##
				return 5;
#if SAFEHOOK_X64
			case sizeof(uint64_t): // jmp [rip+0] -> 0xFF 0x25 00 00 00 00 >> ## ## ## ## ## ## ## ##
				return 14;
#else
			case sizeof(uint64_t): // on x86, jmp rel32 wraps the full 4GB address space
				return 5;
#endif
			default:
				break;
		}

		return 0;
	}

	inline String GetAddressModuleName(SafeAddress address)
	{
		if (!address.IsValid())
			return String('?', sizeof(void*) * 2);

		HMODULE hModule = nullptr;
		char moduleName[MAX_PATH] = { 0 };
		if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)address.get(), &hModule))
		{
			sprintf_s(moduleName, sizeof(moduleName), "0x%p", (void*)address.get());
			return moduleName;
		}

		if (GetModuleFileNameA(hModule, moduleName, sizeof(moduleName)) == 0)
			return String('?', sizeof(void*) * 2);

		if (char *lastSlash = strrchr(moduleName, '\\'); lastSlash)
			strcpy_s(moduleName, sizeof(moduleName), lastSlash + 1);

		if (char* space = strchr(moduleName, ' '); space) // if we have space in a module name, we should be quoting it
		{
			size_t len = strlen(moduleName);
			if (len + 3 <= sizeof(moduleName))
			{
				memmove(moduleName + 1, moduleName, len); // give some space for quotes
				moduleName[0] = '\"';
				moduleName[len + 1] = '\"';
				moduleName[len + 2] = '\0';
			}
		}

		uintptr_t diff = (uintptr_t)address.get() - (uintptr_t)hModule;
		if (diff > 0)
		{
			size_t len = strlen(moduleName);
			sprintf_s(moduleName + len, sizeof(moduleName) - len, "+0x%llX", (unsigned long long)diff);
			return moduleName;
		}

		return moduleName;
	}

	// Helper to safely read a pointer in the current process space without crashing
	inline bool SafeReadPointer(uintptr_t address, uintptr_t& outValue)
	{
		if (address == 0)
			return false;
			
		bool success = false;
		SAFEHOOK_SAFE_OP(
			outValue = *(const uintptr_t*)address;
			success = true;
		);
		
		return success;
	}

	// Function that works the same as Cheat Engine's address getter
	// Behavior as: "moduleName"+offset1+offset2+...+offsetN
	// Supports pointer dereference with brackets: [["moduleName" + offset1] + offset2]+offset3
	inline SafeAddress GetAddressByName(const char* strAddress)
	{
		if (!strAddress || !*strAddress)
			return SafeAddress((void*)nullptr);

		const char* p = strAddress;

		auto skipWhitespace = [&]()
		{
			while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
				p++;
		};

		auto parsePrimary = [&](auto& self) -> uintptr_t
		{
			skipWhitespace();

			if (*p == '\0')
				return 0;

			if (*p == '[')
			{
				p++;
				uintptr_t innerAddress = self(self);
				skipWhitespace();
				if (*p == ']')
					p++;

				uintptr_t dereferencedVal = 0;
				if (!SafeReadPointer(innerAddress, dereferencedVal))
					return 0;

				return dereferencedVal;
			}

			if (*p == '\"' || *p == '\'')
			{
				char quoteChar = *p++;
				const char* start = p;
				while (*p && *p != quoteChar)
					p++;

				char moduleName[MAX_PATH] = { 0 };
				size_t len = p - start;
				if (len >= MAX_PATH)
					len = MAX_PATH - 1;
				strncpy_s(moduleName, start, len);

				if (*p == quoteChar)
					p++;

				HMODULE hMod = GetModuleHandleA(moduleName);
				return (uintptr_t)hMod;
			}

			const char* start = p;
			while (*p && *p != '+' && *p != '-' && *p != ']' && *p != ' ' && *p != '\t')
				p++;

			size_t tokenLen = p - start;
			char token[MAX_PATH] = { 0 };
			if (tokenLen >= MAX_PATH)
				tokenLen = MAX_PATH - 1;
			strncpy_s(token, start, tokenLen);

			HMODULE hMod = GetModuleHandleA(token);
			if (hMod != nullptr)
				return (uintptr_t)hMod;

			char* endPtr = nullptr;
			uintptr_t val = (uintptr_t)strtoull(token, &endPtr, 16);
			return val;
		};

		auto evaluateExpr = [&](auto& self) -> uintptr_t
		{
			skipWhitespace();
			uintptr_t result = parsePrimary(self);

			while (true)
			{
				skipWhitespace();
				if (*p != '+' && *p != '-')
					break;

				char op = *p++;
				uintptr_t operand = parsePrimary(self);
				if (op == '+')
					result += operand;
				else if (op == '-')
					result -= operand;
			}

			return result;
		};

		uintptr_t finalAddress = evaluateExpr(evaluateExpr);
		return SafeAddress(finalAddress);
	}

	inline SafeAddress::SafeAddress(const char *address)
	{
		*this = GetAddressByName(address);
	}

	inline String SafeAddress::to_str()
	{
		return GetAddressModuleName(*this);
	}

	class PageController
	{
	public:
		static inline constexpr size_t PAGE_SIZE = 0x1000;
		static inline size_t VIRTUAL_PAGE_SIZE = getAllocationGranularity();

	protected:
		class Page
		{
		protected:
			struct Block
			{
				void* m_baseptr;
				size_t m_size;
				size_t m_alignment;

				Block* m_pNext, * m_pPrev;

				Block(void* baseptr, size_t size, size_t alignment) : m_baseptr(baseptr), m_size(size), m_alignment(alignment), m_pNext(nullptr), m_pPrev(nullptr) {}

				void chain(Block* pNext, Block* pPrev)
				{
					m_pNext = pNext;
					m_pPrev = pPrev;

					if (pNext)
						pNext->m_pPrev = this;

					if (pPrev)
						pPrev->m_pNext = this;
				}

				void unchain()
				{
					if (m_pNext)
						m_pNext->m_pPrev = m_pPrev;

					if (m_pPrev)
						m_pPrev->m_pNext = m_pNext;

					m_pNext = nullptr;
					m_pPrev = nullptr;
				}
			};

			void chainBlock(Block* pBlock)
			{
				if (!m_pFirstBlock)
				{
					m_pFirstBlock = pBlock;
					m_pLastBlock = pBlock;

					pBlock->m_pNext = nullptr;
					pBlock->m_pPrev = nullptr;
				}
				else
				{
					pBlock->chain(nullptr, m_pLastBlock);

					m_pLastBlock = pBlock;
				}
			}

			void unchainBlock(Block* pBlock)
			{
				if (pBlock == m_pFirstBlock)
					m_pFirstBlock = pBlock->m_pNext;

				if (pBlock == m_pLastBlock)
					m_pLastBlock = pBlock->m_pPrev;

				pBlock->unchain();
			}

			void* m_base;
			void* m_nextFree;
			void* m_end;

			Block* m_pFirstBlock, * m_pLastBlock;

		public:
			Page() : m_base(nullptr), m_nextFree(nullptr), m_end(nullptr), m_pFirstBlock(nullptr), m_pLastBlock(nullptr) {}
			Page(void* base, size_t size)
			{
				init(base, size);
			}

			Page(const Page& other) noexcept
			{
				m_base = other.m_base;
				m_nextFree = other.m_nextFree;
				m_end = other.m_end;
				m_pFirstBlock = other.m_pFirstBlock;
				m_pLastBlock = other.m_pLastBlock;
			}

			Page(Page&& other)
			{
				if (this != &other)
				{
					m_base = other.m_base;
					m_nextFree = other.m_nextFree;
					m_end = other.m_end;
					m_pFirstBlock = other.m_pFirstBlock;
					m_pLastBlock = other.m_pLastBlock;

					other.m_base = nullptr;
					other.m_nextFree = nullptr;
					other.m_end = nullptr;
					other.m_pFirstBlock = nullptr;
					other.m_pLastBlock = nullptr;
				}
			}

			Page& operator=(const Page& other) noexcept
			{
				m_base = other.m_base;
				m_nextFree = other.m_nextFree;
				m_end = other.m_end;
				m_pFirstBlock = other.m_pFirstBlock;
				m_pLastBlock = other.m_pLastBlock;

				return *this;
			}

			Page& operator=(Page&& other)
			{
				if (this != &other)
				{
					m_base = other.m_base;
					m_nextFree = other.m_nextFree;
					m_end = other.m_end;
					m_pFirstBlock = other.m_pFirstBlock;
					m_pLastBlock = other.m_pLastBlock;

					other.m_base = nullptr;
					other.m_nextFree = nullptr;
					other.m_end = nullptr;
					other.m_pFirstBlock = nullptr;
					other.m_pLastBlock = nullptr;
				}
				return *this;
			}

			size_t size() const { return (uintptr_t)m_end - (uintptr_t)m_base; }
			Block* firstBlock() const { return m_pFirstBlock; }
			Block* lastBlock() const { return m_pLastBlock; }

			void init(void* base, size_t size)
			{
				m_base = m_nextFree = base;
				m_end = (void*)((uintptr_t)base + size);

				m_pFirstBlock = m_pLastBlock = nullptr;
			}

			void deinit()
			{
				for (Block* pBlock = m_pFirstBlock; pBlock;)
				{
					Block* pNext = pBlock->m_pNext;

					delete pBlock;
					pBlock = pNext;
				}

				m_pFirstBlock = m_pLastBlock = nullptr;
				m_base = m_nextFree = m_end = nullptr;
			}

			void* getNextFree() const { return m_nextFree; }

			void* alloc(size_t size, size_t alignment = SAFEHOOK_BY_ARCH(32, 64))
			{
				if (!m_base)
					SAFEHOOK_REPORT_HERE("Page is not initialized!");

				uintptr_t current = (uintptr_t)m_nextFree;
				if (align(current + size, alignment) > (uintptr_t)m_end) // out of memory
					return nullptr;

				m_nextFree = (void*)align(current + size, alignment);

				Block* pBlock = new Block((void*)current, size, alignment);
				chainBlock(pBlock);

				return pBlock->m_baseptr;
			}

			void free(void* ptr)
			{
				if (!ptr)
					return;

				if (!m_base) // not that critical to throw an exception here
					return;

				if (ptr < m_base || ptr >= m_end)
				{
					SilentReport("It's not our pointer: %p %p\n", ptr, m_base);
					return;
				}

				for (Block* pBlock = m_pFirstBlock; pBlock; pBlock = pBlock->m_pNext)
				{
					if (pBlock->m_baseptr == ptr)
					{
						if (pBlock == m_pLastBlock)
							m_nextFree = pBlock->m_baseptr;

						unchainBlock(pBlock);
						delete pBlock;
						return;
					}
				}
			}

			friend class PageController;
			friend class AllocationRegion;
		};

		class AllocationRegion
		{
		protected:
			void* m_baseAddress;
			size_t m_size;

			LONG m_allocRefCount;

			Vector<Page> m_pages;

		public:
			AllocationRegion() : m_baseAddress(nullptr), m_size(0), m_allocRefCount(0) {}
			~AllocationRegion()
			{
				deinit();
			}

			bool init(size_t size)
			{
				if (!size)
					return false;

				m_baseAddress = VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
				if (!m_baseAddress)
					return false;

				m_size = size;
				m_allocRefCount = 0;

				m_pages.reserve(size / PAGE_SIZE);
				for (size_t i = 0; i < size / PAGE_SIZE; ++i)
				{
					Page page;
					page.init((void*)align((uintptr_t)m_baseAddress + i * PAGE_SIZE, PAGE_SIZE), PAGE_SIZE);

					m_pages.push_back(std::move(page));
				}

				return true;
			}

#if SAFEHOOK_X64
			// can be used to initialize region near the module or something else
			bool initNear(SafeAddress from, size_t size)
			{
				if (!size)
					return false;

				auto tryAllocAt = [&](uintptr_t candidate) -> bool
				{
					m_baseAddress = VirtualAlloc((LPVOID)candidate, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
					if (!m_baseAddress)
						return false;

					m_size = size;
					m_allocRefCount = 0;

					m_pages.reserve(size / PAGE_SIZE);
					for (size_t i = 0; i < size / PAGE_SIZE; ++i)
					{
						Page page;
						page.init((void*)align((uintptr_t)m_baseAddress + i * PAGE_SIZE, PAGE_SIZE), PAGE_SIZE);

						m_pages.push_back(std::move(page));
					}

					return true;
				};

				const size_t gran = VIRTUAL_PAGE_SIZE ? VIRTUAL_PAGE_SIZE : 0x10000;
				const uintptr_t maxRange = 0x7FFF0000;
				const uintptr_t minAddr = from.get() > maxRange ? (from.get() - maxRange) : 0;
				const uintptr_t maxAddr = from.get() + maxRange;

				// Search forward from `from`
				for (uintptr_t addr = from.get(); addr <= maxAddr;)
				{
					MEMORY_BASIC_INFORMATION mbi{ 0 };
					if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)))
						break;

					if (mbi.State == MEM_FREE)
					{
						uintptr_t candidate = align((uintptr_t)mbi.BaseAddress, gran);
						uintptr_t regionEnd = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
						if (candidate >= minAddr && candidate <= maxAddr && candidate + size <= regionEnd)
						{
							if (tryAllocAt(candidate))
								return true;
						}
					}

					uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
					if (next <= addr)
						break;
					addr = next;
				}

				// Search backward from `from`
				for (uintptr_t addr = from.get(); addr > minAddr;)
				{
					MEMORY_BASIC_INFORMATION mbi{ 0 };
					if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)))
						break;

					if (mbi.State == MEM_FREE)
					{
						uintptr_t regionStart = (uintptr_t)mbi.BaseAddress;
						uintptr_t regionEnd = regionStart + mbi.RegionSize;
						if (regionEnd >= size)
						{
							uintptr_t candidate = (regionEnd - size) & ~(gran - 1);
							if (candidate >= regionStart && candidate >= minAddr && candidate <= maxAddr)
							{
								if (tryAllocAt(candidate))
									return true;
							}
						}
					}

					uintptr_t base = (uintptr_t)mbi.BaseAddress;
					if (base == 0 || base <= minAddr)
						break;
					addr = base - 1;
				}

				return false;
			}
#endif

			void deinit()
			{
				for (Page& page : m_pages)
					page.deinit();

				m_pages.clear();

				if (m_baseAddress)
					VirtualFree(m_baseAddress, 0, MEM_RELEASE);

				m_baseAddress = nullptr;
				m_size = 0;
			}

			void* alloc(size_t size, size_t alignment = SAFEHOOK_BY_ARCH(32, 64))
			{
				for (Page& page : m_pages)
				{
					void* ptr = page.alloc(size, alignment);
					if (ptr)
					{
						m_allocRefCount++;
						return ptr;
					}
				}
				return nullptr;
			}
#if SAFEHOOK_X64
			bool checkDistance2GB(SafeAddress from) const
			{
				if (!m_baseAddress)
					return false;

				return GetDistanceTypeSize(from, SafeAddress(m_baseAddress)) <= sizeof(uint32_t);
			}
#endif

			void free(void* ptr)
			{
				if (!ptr)
					return;

				for (Page& page : m_pages)
				{
					if (ptr >= page.m_base && ptr < page.m_end)
					{
						page.free(ptr);
						m_allocRefCount--;
						return;
					}
				}
			}

			friend class PageController;
		};

		Vector<AllocationRegion*> m_regions;
#if SAFEHOOK_X64
		Vector<AllocationRegion*> m_nearRegions;
#endif
	public:
		PageController() {}
		~PageController()
		{
			for (AllocationRegion* pRegion : m_regions)
			{
				pRegion->deinit();
				delete pRegion;
			}

#if SAFEHOOK_X64
			for (AllocationRegion* pRegion : m_nearRegions)
			{
				pRegion->deinit();
				delete pRegion;
			}
#endif
		}

		void* alloc(size_t size, size_t alignment = SAFEHOOK_BY_ARCH(32, 64))
		{
			if (!size)
				return nullptr;

			for (AllocationRegion* pRegion : m_regions)
			{
				void* ptr = pRegion->alloc(size, alignment);
				if (ptr)
					return ptr;
			}

			AllocationRegion* pRegion = new AllocationRegion();
			if (!pRegion->init(VIRTUAL_PAGE_SIZE))
			{
				delete pRegion;
				SAFEHOOK_THROW_FORMAT("Could not even allocate page in whole virtual memory space, huh???? %zu", size);
				return nullptr;
			}

			m_regions.push_back(pRegion);
			return pRegion->alloc(size, alignment);
		}
#if SAFEHOOK_X64
		void* allocNear(SafeAddress from, size_t size, size_t alignment = SAFEHOOK_BY_ARCH(32, 64))
		{
			if (!size)
				return nullptr;

			for (AllocationRegion* pRegion : m_nearRegions)
			{
				if (pRegion->checkDistance2GB(from))
				{
					void* ptr = pRegion->alloc(size, alignment);
					if (ptr)
						return ptr;
				}
			}

			AllocationRegion* pRegion = new AllocationRegion();
			if (!pRegion->initNear(from, VIRTUAL_PAGE_SIZE))
			{
				delete pRegion;
				SilentReport("Could not allocate near base page, maybe try allocating in whole virtual memory space? %p\n", from.get());
				return nullptr;
			}

			m_nearRegions.push_back(pRegion);
			return pRegion->alloc(size, alignment);
		}
#endif

		void release(void* ptr)
		{
			if (!ptr)
				return;

			for (AllocationRegion*& pRegion : m_regions)
			{
				if (ptr >= pRegion->m_baseAddress && ptr < (void*)((uintptr_t)pRegion->m_baseAddress + pRegion->m_size))
				{
					pRegion->free(ptr);
					if (pRegion->m_allocRefCount == 0)
					{
						pRegion->deinit();
						m_regions.erase(&pRegion);
						delete pRegion;
					}
					return;
				}
			}
#if SAFEHOOK_X64 // only x64 has near allocation, not critical to check for x86
			for (AllocationRegion*& pRegion : m_nearRegions)
			{
				if (ptr >= pRegion->m_baseAddress && ptr < (void*)((uintptr_t)pRegion->m_baseAddress + pRegion->m_size))
				{
					pRegion->free(ptr);
					if (pRegion->m_allocRefCount == 0)
					{
						pRegion->deinit();
						m_nearRegions.erase(&pRegion);
						delete pRegion;
					}
					return;
				}
			}
#endif
		}

#if SAFEHOOK_X64
		// use it to have a region for hooking into specific module
		AllocationRegion* allocRegionMod(void* base, size_t size)
		{
			AllocationRegion* pRegion = new AllocationRegion();
			if (!pRegion->initNear(base, size))
			{
				delete pRegion;
				SilentReport("Oh fiddlesticks! %p\n", base);
				return nullptr;
			}

			m_nearRegions.push_back(pRegion); // still track it, shall we?

			return pRegion;
		}
#endif
	};

	inline PageController g_pageController;

#if SAFEHOOK_X64
	// Class to initialize a page for a specific module, ensuring that the page is allocated near the module's base address that is important for x64 hooking scenarios.	
	class PageControllerPageInitModule
	{
	public:
		PageControllerPageInitModule(const char* moduleName)
		{
			HMODULE hModule = GetModuleHandleA(moduleName);
			if (!hModule)
			{
				SilentReport("Could not get handle for module %s, maybe it's not loaded yet?\n", moduleName);
				return;
			}

			MEMORY_BASIC_INFORMATION mbi{ 0 };
			if (!VirtualQuery((LPCVOID)hModule, &mbi, sizeof(mbi)))
			{
				SilentReport("Could not query memory information for module %s\n", moduleName);
				return;
			}

			if (mbi.State != MEM_COMMIT)
			{
				SilentReport("Module %s is not committed in memory, cannot allocate near it!\n", moduleName);
				return;
			}

			/*
			if (mbi.RegionSize < PageController::VIRTUAL_PAGE_SIZE) // bruh
				SAFEHOOK_THROW_FORMAT("Module %s is smaller than the virtual page size!", moduleName);
			*/

			if (!g_pageController.allocRegionMod((void*)mbi.BaseAddress, PageController::VIRTUAL_PAGE_SIZE))
			{
				SilentReport("Could not allocate a page near the %s module\n", moduleName);
			}
		}
	};
#endif

	class scoped_unprotect
	{
		SafeAddress address;
		size_t size;
		DWORD old_protect;
	public:
		scoped_unprotect() : old_protect(0), address(uintptr_t(0)), size(0) {}

		void unprotect(SafeAddress address, size_t size)
		{
			if (!address.get() || !size)
			{
				if (!address.get())
					SAFEHOOK_THROW("Cannot operate on null address!");
				else if (!size)
					SAFEHOOK_THROW("Cannot operate on zero size!");
			}

			if (this->address.get() && this->size)
				VirtualProtect((LPVOID)this->address.get(), this->size, old_protect, &old_protect);

			this->address = address;
			this->size = size;
			VirtualProtect((LPVOID)address.get(), size, PAGE_EXECUTE_READWRITE, &old_protect);
		}

		void reprotect()
		{
			if (this->address.get() && this->size)
				VirtualProtect((LPVOID)this->address.get(), this->size, old_protect, &old_protect);

			this->address = uintptr_t(0);
			this->size = 0;
		}

		scoped_unprotect(SafeAddress address, size_t size) : address(uintptr_t(0)), size(0), old_protect(0)
		{
			unprotect(address, size);
		}

		~scoped_unprotect()
		{
			reprotect();
		}
	};

	namespace detail
	{
		template <typename T>
		SAFEHOOK_NOINLINE void CallWithCppCatch(T& func, const char* contextName)
		{
			try
			{
				func();
			}
			catch (const SafeHook::Exception& e)
			{
				ReportException(e);
			}
			catch (...)
			{
				SilentReport("Unknown exception occurred in %s!\n", contextName);
			}
		}

		template <typename T>
		SAFEHOOK_NOINLINE void CallWithSEH(T& func, const char* contextName)
		{
			SAFEHOOK_SAFE_OP(
				CallWithCppCatch(func, contextName);
			);
		}
	}

	// Executes a function while holding a slim lock to ensure thread safety and prevent race conditions.
	template <typename T>
	SAFEHOOK_FORCEINLINE void Sync(T func)
	{
		scoped_slim_lock scopedLock(&g_slimLock);
		detail::CallWithSEH(func, "Sync");
	}

	// Executes a function while holding a slim lock and suspends all threads besides the main one
	template <typename T>
	SAFEHOOK_FORCEINLINE void SyncLock(T func)
	{
		scoped_slim_lock scopedLock(&g_slimLock);
		Vector<DWORD> threadIds;
		auto invoke = [&]() { func(threadIds); };
		if (EnumerateThreads(threadIds))
		{
			SuspendThreads(threadIds);
			detail::CallWithSEH(invoke, "SyncLock");
			ResumeThreads(threadIds);
		}
		else
		{
			detail::CallWithSEH(invoke, "SyncLock");
		}
	}

	// Fills a memory region with the specified value. If vp is true, it temporarily unprotects the memory region to allow writing.
	SAFEHOOK_FORCEINLINE void MemoryFill(SafeAddress address, unsigned char value, size_t size, bool vp = true)
	{
		if (vp)
		{
			scoped_unprotect unprotect(address.get(), size);

			memset((void*)address.get(), value, size);
		}
		else
		{
			memset((void*)address.get(), value, size);
		}
	}

	// Writes an object of type T to the specified address. If vp is true, it temporarily unprotects the memory region to allow writing.
	template <typename T>
	SAFEHOOK_FORCEINLINE void WriteObject(SafeAddress address, const T& object, bool vp = true)
	{
		if (vp)
		{
			scoped_unprotect unprotect(address.get(), sizeof(T));

			memcpy((void*)address.get(), &object, sizeof(T));
		}
		else
		{
			memcpy((void*)address.get(), &object, sizeof(T));
		}
	}

	// Writes a value of type T to the specified address. If vp is true, it temporarily unprotects the memory region to allow writing.
	template <typename T>
	SAFEHOOK_FORCEINLINE void WriteMemory(SafeAddress address, T value, bool vp = true)
	{
		if (vp)
		{
			scoped_unprotect unprotect(address.get(), sizeof(T));

			*(T*)address.get() = value;
		}
		else
		{
			*(T*)address.get() = value;
		}
	}

	// Writes raw memory to the specified address from the provided data buffer. If vp is true, it temporarily unprotects the memory region to allow writing.
	SAFEHOOK_FORCEINLINE void WriteMemoryRaw(SafeAddress address, const void* data, size_t size, bool vp = true)
	{
		if (vp)
		{
			scoped_unprotect unprotect(address.get(), size);

			memcpy((void*)address.get(), data, size);
		}
		else
		{
			memcpy((void*)address.get(), data, size);
		}
	}

	// Reads a value of type T from the specified address. If vp is true, it temporarily unprotects the memory region to allow reading.
	template <typename T>
	SAFEHOOK_FORCEINLINE T ReadMemory(SafeAddress address, bool vp = true)
	{
		if (vp)
		{
			scoped_unprotect unprotect(address.get(), sizeof(T));

			return *(T*)address.get();
		}
		else
		{
			return *(T*)address.get();
		}
	}

	// Reads raw memory from the specified address into the provided data buffer. If vp is true, it temporarily unprotects the memory region to allow reading.
	SAFEHOOK_FORCEINLINE void ReadMemoryRaw(SafeAddress address, void* data, size_t size, bool vp = true)
	{
		if (vp)
		{
			scoped_unprotect unprotect(address.get(), size);
			memcpy(data, (void*)address.get(), size);
		}
		else
		{
			memcpy(data, (void*)address.get(), size);
		}
	}

	// An RAII utility class that backs up a memory region upon construction and restores it upon destruction. It can be used to temporarily modify memory and ensure it is restored to its original state.
	class scoped_backup
	{
		SafeAddress address;
		size_t size;
		unsigned char* backup;

	public:
		scoped_backup() : address(uintptr_t(0)), size(0), backup(nullptr) {}

		scoped_backup(SafeAddress address, size_t size) : address(address), size(size), backup(nullptr)
		{
			store(address, size);
		}

		~scoped_backup()
		{
			restore();
			if (backup)
			{
				delete[] backup;
				backup = nullptr;
			}
		}

		void store(SafeAddress address, size_t size)
		{
			if (!address.get() || !size)
			{
				if (!address.get())
					SAFEHOOK_THROW("Cannot operate on null address!");
				else if (!size)
					SAFEHOOK_THROW("Cannot operate on zero size!");
			}

			if (backup)
				delete[] backup;

			this->address = address;
			this->size = size;

			backup = new unsigned char[size];
			ReadMemoryRaw(address, backup, size);
		}

		void restore(bool bCheck = true)
		{
			if (backup)
			{
				if (bCheck)
				{
					if (!address.IsValid())
						return;
				}

				WriteMemoryRaw(address, backup, size);
				FlushInstructionCache(GetCurrentProcess(), (LPCVOID)address.get(), size);
			}
		}

		bool empty() const { return !address.get() || !size || !backup; }

		void clear()
		{
			if (backup)
			{
				delete[] backup;
				backup = nullptr;
			}
			address = uintptr_t(0);
			size = 0;
		}

		friend class Hook;
		friend class MidAsmHook;
	};

	// Get the destination address of a branch instruction (jmp, call, etc.) at the given address.
	inline uintptr_t GetBranchDestination(SafeAddress address)
	{
		hde_s disasm = { 0 };
		HDE_DISASM((uint8_t*)(address.get()), &disasm);
		CHECK_ERROR(disasm);

		if (disasm.flags & F_RELATIVE)
		{
			switch (disasm.flags & (F_IMM8 | F_IMM16 | F_IMM32 | SAFEHOOK_BY_ARCH(0, F_IMM64))) // Would be converting to signed type, so we can use and fixate on different offsets, e.g. jmp +-rel8, +-rel32, etc.
			{
				case F_IMM8:
					return (uintptr_t)(address.get() + disasm.len + (char)disasm.imm.imm8);
				case F_IMM16:
					return (uintptr_t)(address.get() + disasm.len + (short)disasm.imm.imm16);
				case F_IMM32:
					return (uintptr_t)(address.get() + disasm.len + (int)disasm.imm.imm32);
#if SAFEHOOK_X64
				case F_IMM64:
					return (uintptr_t)(address.get() + disasm.len + (long long)disasm.imm.imm64); // thinking about it, how can we have relative with 8 bytes long pointer?
#endif
				default:
					break;
			}
		}
		else
		{
			if (disasm.opcode == 0xFF && (disasm.flags & F_MODRM))
			{
				if ((disasm.modrm & 0xC7) == 0x15 || (disasm.modrm & 0xC7) == 0x25) // call/jmp [mem32] or [rip+disp32]
				{
#if SAFEHOOK_X64
					return *(uintptr_t*)(address.get() + disasm.len + (int32_t)disasm.disp.disp32);
#else
					return *(uintptr_t*)(uintptr_t)disasm.disp.disp32;
#endif
				}
			}
			else
			{
				switch (disasm.flags & (F_IMM8 | F_IMM16 | F_IMM32 | SAFEHOOK_BY_ARCH(0, F_IMM64)))
				{
					case F_IMM8:
						return (uintptr_t)(char)disasm.imm.imm8;
					case F_IMM16:
						return (uintptr_t)(short)disasm.imm.imm16;
					case F_IMM32:
						return (uintptr_t)(int)disasm.imm.imm32;
#if SAFEHOOK_X64
					case F_IMM64:
						return (uintptr_t)(long long)disasm.imm.imm64;
#endif
					default:
						break;
				}
			}
		}

		return 0;
	}

	// Make a relative offset from the source address to the destination address, taking into account the size of the instruction.
	SAFEHOOK_FORCEINLINE uintptr_t MakeRelativeOffset(SafeAddress src, SafeAddress dst, size_t instructionSize)
	{
		return (uintptr_t)(dst.get() - (src.get() + instructionSize));
	}

	struct PatchDifference // Used to check the the DLL's or EXE's patched bytes
	{
		SafeAddress m_address;
		Vector<unsigned char> m_originalBytes;
		Vector<unsigned char> m_modifiedBytes;

		PatchDifference() : m_address(uintptr_t(0)) {}

		PatchDifference(SafeAddress address, const Vector<unsigned char>& originalBytes, const Vector<unsigned char>& modifiedBytes)
			: m_address(address), m_originalBytes(originalBytes), m_modifiedBytes(modifiedBytes) {}

		void restore()
		{
			if (m_address.IsValid() && !m_originalBytes.empty())
				WriteMemoryRaw(m_address, m_originalBytes.data(), m_originalBytes.size());
		}
	};

	namespace detail
	{
		inline size_t RvaToFileOffset(const IMAGE_NT_HEADERS* ntHeaders, DWORD rva)
		{
			const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(ntHeaders);
			for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i, ++section)
			{
				DWORD size = section->Misc.VirtualSize ? section->Misc.VirtualSize : section->SizeOfRawData;
				if (rva >= section->VirtualAddress && rva < section->VirtualAddress + size)
				{
					DWORD offsetInSection = rva - section->VirtualAddress;
					if (offsetInSection < section->SizeOfRawData)
						return static_cast<size_t>(section->PointerToRawData) + offsetInSection;
					return SIZE_MAX;
				}
			}
			return SIZE_MAX;
		}

		inline void ApplyBaseRelocations(Vector<unsigned char>& diskBuffer, IMAGE_NT_HEADERS* ntHeaders, uintptr_t memBase)
		{
			intptr_t delta = static_cast<intptr_t>(memBase) - static_cast<intptr_t>(ntHeaders->OptionalHeader.ImageBase);
			if (delta == 0)
				return;

			if (ntHeaders->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_BASERELOC)
				return;

			const IMAGE_DATA_DIRECTORY& relocDir = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
			if (relocDir.VirtualAddress == 0 || relocDir.Size < sizeof(IMAGE_BASE_RELOCATION))
				return;

			size_t relocFileOffset = RvaToFileOffset(ntHeaders, relocDir.VirtualAddress);
			if (relocFileOffset == SIZE_MAX || relocFileOffset + relocDir.Size > diskBuffer.size())
				return;

			size_t processed = 0;
			while (processed + sizeof(IMAGE_BASE_RELOCATION) <= relocDir.Size)
			{
				auto* block = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(diskBuffer.data() + relocFileOffset + processed);
				if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || processed + block->SizeOfBlock > relocDir.Size)
					break;

				size_t entryCount = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
				const WORD* entries = reinterpret_cast<const WORD*>(block + 1);

				for (size_t i = 0; i < entryCount; ++i)
				{
					WORD type = entries[i] >> 12;
					WORD offset = entries[i] & 0x0FFF;

					if (type == IMAGE_REL_BASED_ABSOLUTE)
						continue;

					size_t targetFileOffset = RvaToFileOffset(ntHeaders, block->VirtualAddress + offset);
					if (targetFileOffset == SIZE_MAX)
						continue;

					if (type == IMAGE_REL_BASED_DIR64)
					{
						if (targetFileOffset + sizeof(uint64_t) <= diskBuffer.size())
						{
							auto* ptr = reinterpret_cast<uint64_t*>(diskBuffer.data() + targetFileOffset);
							*ptr = static_cast<uint64_t>(static_cast<int64_t>(*ptr) + delta);
						}
					}
					else if (type == IMAGE_REL_BASED_HIGHLOW)
					{
						if (targetFileOffset + sizeof(uint32_t) <= diskBuffer.size())
						{
							auto* ptr = reinterpret_cast<uint32_t*>(diskBuffer.data() + targetFileOffset);
							*ptr = static_cast<uint32_t>(static_cast<int32_t>(*ptr) + static_cast<int32_t>(delta));
						}
					}
				}

				processed += block->SizeOfBlock;
			}
		}

		inline bool HasAVX2Support()
		{
			int cpuInfo[4] = { 0 };
			__cpuidex(cpuInfo, 0, 0);
			if (cpuInfo[0] < 7)
				return false;

			__cpuidex(cpuInfo, 1, 0);
			bool osxsave = (cpuInfo[2] & (1 << 27)) != 0;
			bool avx = (cpuInfo[2] & (1 << 28)) != 0;
			if (!osxsave || !avx)
				return false;

			unsigned long long xcrFeatureMask = _xgetbv(_XCR_XFEATURE_ENABLED_MASK);
			if ((xcrFeatureMask & 0x6) != 0x6)
				return false;

			__cpuidex(cpuInfo, 7, 0);
			bool avx2 = (cpuInfo[1] & (1 << 5)) != 0;
			return avx2;
		}
	}

	inline Vector<PatchDifference> InvokePatchDiff(const char* moduleName, bool* done = nullptr)
	{
		Vector<PatchDifference> differences;

		auto finish = [&](const Vector<PatchDifference>& diffs)
		{
			if (done) *done = true;
			return diffs;
		};

		HMODULE hModule = GetModuleHandleA(moduleName);
		if (!hModule) return finish(differences);

		MODULEINFO moduleInfo{};
		if (!GetModuleInformation(GetCurrentProcess(), hModule, &moduleInfo, sizeof(moduleInfo)))
			return finish(differences);

		char moduleNameBuffer[MAX_PATH] = { 0 };
		if (!GetModuleFileNameA(hModule, moduleNameBuffer, sizeof(moduleNameBuffer)))
			return finish(differences);

		Vector<unsigned char> diskBuffer;
		FILE* file = _fsopen(moduleNameBuffer, "rb", _SH_DENYNO);
		if (file)
		{
			fseek(file, 0, SEEK_END);
			long fileSize = ftell(file);
			fseek(file, 0, SEEK_SET);

			if (fileSize > 0)
			{
				diskBuffer.resize(static_cast<size_t>(fileSize));
				size_t bytesRead = fread(diskBuffer.data(), 1, static_cast<size_t>(fileSize), file);
				if (bytesRead != static_cast<size_t>(fileSize))
					diskBuffer.clear();
			}
			fclose(file);
		}

		if (diskBuffer.size() < sizeof(IMAGE_DOS_HEADER))
			return finish(differences);

		auto* dosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(diskBuffer.data());
		if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE ||
			dosHeader->e_lfanew < 0 ||
			static_cast<size_t>(dosHeader->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > diskBuffer.size())
		{
			return finish(differences);
		}

		auto* ntHeaders = reinterpret_cast<IMAGE_NT_HEADERS*>(diskBuffer.data() + dosHeader->e_lfanew);
		if (ntHeaders->Signature != IMAGE_NT_SIGNATURE)
			return finish(differences);

		auto* sectionHeaders = IMAGE_FIRST_SECTION(ntHeaders);
		size_t sectionsEndOffset = reinterpret_cast<unsigned char*>(sectionHeaders + ntHeaders->FileHeader.NumberOfSections) - diskBuffer.data();
		if (sectionsEndOffset > diskBuffer.size())
			return finish(differences);

		uintptr_t memBase = reinterpret_cast<uintptr_t>(moduleInfo.lpBaseOfDll);

		// Relocate the on-disk image in memory so ASLR-adjusted addresses match the live module
		detail::ApplyBaseRelocations(diskBuffer, ntHeaders, memBase);

		// Determine IAT RVA range in case the IAT sits inside an executable/code section
		DWORD iatRva = 0;
		DWORD iatSize = 0;
		if (ntHeaders->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IAT)
		{
			iatRva = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress;
			iatSize = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size;
		}

		const bool useAVX2 = detail::HasAVX2Support();

		for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i)
		{
			const IMAGE_SECTION_HEADER& sec = sectionHeaders[i];

			bool isCode = (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) || (sec.Characteristics & IMAGE_SCN_CNT_CODE);
			bool isWritable = (sec.Characteristics & IMAGE_SCN_MEM_WRITE);

			if (!isCode || isWritable)
				continue;

			size_t compareSize = sec.SizeOfRawData > sec.Misc.VirtualSize ? sec.Misc.VirtualSize : sec.SizeOfRawData;
			if (compareSize == 0)
				continue;

			if (static_cast<size_t>(sec.PointerToRawData) + compareSize > diskBuffer.size())
				continue;

			const unsigned char* diskSec = diskBuffer.data() + sec.PointerToRawData;
			const unsigned char* memSec = reinterpret_cast<const unsigned char*>(memBase + sec.VirtualAddress);

			size_t offset = 0;

			while (offset < compareSize)
			{
				if (useAVX2)
				{
					while (offset + sizeof(__m256i) <= compareSize)
					{
						__m256i orig = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(diskSec + offset));
						__m256i mod = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(memSec + offset));
						__m256i diff = _mm256_xor_si256(orig, mod);

						if (!_mm256_testz_si256(diff, diff))
							break;

						offset += sizeof(__m256i);
					}
				}
				else
				{
					while (offset + sizeof(__m128i) <= compareSize)
					{
						__m128i orig = _mm_loadu_si128(reinterpret_cast<const __m128i*>(diskSec + offset));
						__m128i mod = _mm_loadu_si128(reinterpret_cast<const __m128i*>(memSec + offset));
						__m128i diff = _mm_xor_si128(orig, mod);

						if (!_mm_testz_si128(diff, diff))
							break;

						offset += sizeof(__m128i);
					}
				}

				while (offset < compareSize && diskSec[offset] == memSec[offset])
				{
					++offset;
				}

				if (offset >= compareSize)
					break;

				size_t patchStart = offset;

				while (offset < compareSize && diskSec[offset] != memSec[offset])
				{
					++offset;
				}

				size_t patchLength = offset - patchStart;
				DWORD patchRva = sec.VirtualAddress + static_cast<DWORD>(patchStart);

				// Skip differences that fall completely inside the Import Address Table
				if (iatSize > 0 && patchRva >= iatRva && (patchRva + patchLength) <= (iatRva + iatSize))
					continue;

				Vector<unsigned char> original;
				Vector<unsigned char> modified;

				original.resize(patchLength);
				modified.resize(patchLength);

				memcpy(original.data(), diskSec + patchStart, patchLength);
				memcpy(modified.data(), memSec + patchStart, patchLength);

				differences.push_back({
					SafeAddress(reinterpret_cast<uintptr_t>(memSec + patchStart)),
					original,
					modified
				});
			}
		}

		return finish(differences);
	}

	// Make a jump in the source address to the destination address. Returns the previous destination of the jump.
	inline uintptr_t MakeJMP(SafeAddress src, SafeAddress dst, bool vp = true)
	{
		hde_s disasm = { 0 };
		HDE_DISASM((uint8_t*)src.get(), &disasm);
		uintptr_t prev = (disasm.flags & F_ERROR) ? 0 : GetBranchDestination(src);

		intptr_t rel2 = (intptr_t)(dst.get() - (src.get() + 2));
		intptr_t rel5 = (intptr_t)(dst.get() - (src.get() + 5));

		scoped_unprotect x;

		if (rel2 >= INT8_MIN && rel2 <= INT8_MAX)
		{
			if (vp)
				x.unprotect(src.get(), 2);

			WriteMemory<uint8_t>(src, 0xEB, false);
			WriteMemory<uint8_t>(src + 1, (uint8_t)(int8_t)rel2, false);
		}
#if SAFEHOOK_X64
		else if (rel5 >= INT32_MIN && rel5 <= INT32_MAX)
#else
		else
#endif
		{
			if (vp)
				x.unprotect(src.get(), 5);

			WriteMemory<uint8_t>(src, 0xE9, false);
			WriteMemory<uint32_t>(src + 1, (uint32_t)(int32_t)rel5, false);
		}
#if SAFEHOOK_X64
		else
		{
			if (vp)
				x.unprotect(src.get(), 6 + sizeof(void*));

			WriteMemory<uint16_t>(src, 0x25FF, false); // jmp qword ptr [rip+0]
			WriteMemory<uint32_t>(src + 2, 0, false);

			WriteMemory<uintptr_t>(src + 6, dst.get(), false);
		}
#endif

		return prev;
	}

	// Make a call in the source address to the destination address. Returns the previous destination of the call.
	inline uintptr_t MakeCALL(SafeAddress src, SafeAddress dst, bool vp = true)
	{
		hde_s disasm = { 0 };
		HDE_DISASM((uint8_t*)src.get(), &disasm);
		uintptr_t prev = (disasm.flags & F_ERROR) ? 0 : GetBranchDestination(src);

		intptr_t rel5 = (intptr_t)(dst.get() - (src.get() + 5));

		scoped_unprotect x;

#if SAFEHOOK_X64
		if (rel5 >= INT32_MIN && rel5 <= INT32_MAX)
#endif
		{
			if (vp)
				x.unprotect(src.get(), 5);

			WriteMemory<uint8_t>(src, 0xE8, false);
			WriteMemory<uint32_t>(src + 1, (uint32_t)(int32_t)rel5, false);
		}
#if SAFEHOOK_X64
		else
		{
			if (vp)
				x.unprotect(src.get(), 8 + sizeof(void*));

			WriteMemory<uint16_t>(src, 0x15FF, false); // call qword ptr [rip+2]
			WriteMemory<uint32_t>(src + 2, 2, false);

			WriteMemory<uint16_t>(src + 6, 0xEB | (sizeof(void*) << 8), false); // skip pointer to continue execution after call

			WriteMemory<uintptr_t>(src + 8, dst.get(), false);
		}
#endif

		return prev;
	}

	// Makes NOPs (no-operation instructions) in the specified memory region. The size parameter specifies how many bytes to fill with NOPs.
	SAFEHOOK_FORCEINLINE void MakeNOP(SafeAddress address, size_t size, bool vp = true)
	{
		MemoryFill(address, 0x90, size, vp);
	}

	// Makes NOPs (no-operation instructions) in the memory region from src to dst. The size of the region is calculated as dst - src.
	SAFEHOOK_FORCEINLINE void MakeRangedNOP(SafeAddress src, SafeAddress dst, bool vp = true)
	{
		MakeNOP(src, dst - src, vp);
	}

	// Makes a RET (return) instruction at the specified address.
	// If pop is specified, it will pop the specified number of bytes
	SAFEHOOK_FORCEINLINE void MakeRET(SafeAddress address, int pop = 0)
	{
		scoped_unprotect unprotect(address.get(), 1 + (pop ? 2 : 0));
		if (pop)
		{
			WriteMemory<uint8_t>(address, 0xC2, false);
			WriteMemory<uint16_t>(address + 1, pop, false);
		}
		else
		{
			WriteMemory<uint8_t>(address, 0xC3, false);
		}
	}

	// whenether there's tricks in assembly that would make hde disassembler fail, we can use this function to safely skip over the instruction and get the next instruction address
	SAFEHOOK_FORCEINLINE size_t HdeCheckOffsetFor(hde_s* disasm)
	{
		if (disasm->opcode == 0xFF && disasm->flags & F_MODRM)
		{
			switch (disasm->modrm & 0x38)
			{
				case 0x10:	// call
					return disasm->len + 2 + sizeof(uintptr_t); // skip jmp that was made after the call
				case 0x20:	// jmp
					return disasm->len + sizeof(uintptr_t);
				default:
					break;
			}
		}

		return disasm->len;
	}

	// Returns assumed size of the trampoline, which is the number of bytes needed to copy from the source address to create a trampoline. This function disassembles the instructions at the source address until it has enough bytes to accommodate a jump instruction.
	// Note: If you're unsure about trampoline size, add a few extra bytes to be safe
	inline size_t GetTrampolineSize(SafeAddress src)
	{
		// cannot really depend on an non-existent trampoline...

		hde_s disasm = { 0 };
		size_t readOffs = 0;
		size_t size = 0;

		while (readOffs < g_JmpInstructionSize)
		{
			HDE_DISASM((uint8_t*)src.get() + readOffs, &disasm);
			CHECK_ERROR(disasm);

			uint8_t* p = (uint8_t*)src.get() + readOffs;
			if ((*p >= 0x70 && *p <= 0x7F) || (*p == 0x0F && (p[1] >= 0x80 && p[1] <= 0x8F)))
			{
#if SAFEHOOK_X64
				uintptr_t branchDest = GetBranchDestination(p);

				size_t range = GetDistanceTypeSize(p + 2, (uint8_t*)branchDest);
				size_t jmpSize = (range <= sizeof(uint32_t)) ? 5 : 14;

				size += 2 + jmpSize;
#else
				size += 6; // jcc rel8 -> jcc rel32
#endif
			}
			else if (*p >= 0xE0 && *p <= 0xE3)
			{
				// assuming that we are going to redirect LOOP
				size += SAFEHOOK_BY_ARCH(5, 14) + 2 + disasm.len;
			}
			else if (*p == 0x66 || *p == 0x67) // operand size override prefix or address size override prefix
			{
				if (p[1] >= 0xE0 && p[1] <= 0xE3) // why are you here??, ah, the ECX with CX difference, what a waste of bytes, those who put 0x66 before instruction are wasting bytes, or even adding "padding", whatever.
				{
					size += SAFEHOOK_BY_ARCH(5, 14) + 2 + disasm.len;
				}
				else
				{
					size += disasm.len;
				}
			}
			else if (*p == 0xE9 || *p == 0xE8 || *p == 0xEB) // jmp or call or jmp short
			{
				size += SAFEHOOK_BY_ARCH(5, *p == 0xE8 ? 16 : 14);
			}
			else if (*p == 0xFF)
			{
				size_t sz = HdeCheckOffsetFor(&disasm);
				size += sz;
				disasm.len = (uint8_t)sz;
			}
			else if (disasm.flags & F_MODRM && (disasm.modrm & 0xC7) == 0x05)
			{
#if SAFEHOOK_X64
				uint64_t absTarget = (uint64_t)(p + disasm.len + (int32_t)disasm.disp.disp32);
				int64_t newDisp = (int64_t)absTarget - (int64_t)(uintptr_t)(p + disasm.len);

				uint8_t immSize = 0;
				if (disasm.flags & F_IMM8)       immSize = 1;
				else if (disasm.flags & F_IMM16) immSize = 2;
				else if (disasm.flags & F_IMM32) immSize = 4;
				else if (disasm.flags & F_IMM64) immSize = 8;

				uint32_t dispOffset = disasm.len - immSize - 4;
				uint32_t modrmOffset = dispOffset - 1;
				if (newDisp < INT32_MIN || newDisp > INT32_MAX)
				{
					size += 13 + immSize + modrmOffset; // push scratchReg; mov scratchReg, absTarget; original instr - src->scratchReg; pop scratchReg;
				}
				else
#endif
				{
					size += disasm.len;
				}
			}
			else
			{
				size += disasm.len;
			}

			readOffs += disasm.len;
		}

		return size;
	}

	// Disassembles the instruction at the given source address and fills the provided hde_s structure with the disassembly information. Returns true if disassembly was successful, false otherwise.
	// Note: EXCEPTION-FREE, but if the instruction is invalid, it may return false
	// Be aware that it is disassembled by HDE, may not be perfect for mutilations of call/jmp dword ptr [eip+2 ?? 0] due to data being stored in the instruction, or other instructions that have data in them
	inline bool Disassemble(SafeAddress src, hde_s& disasm)
	{
		HDE_DISASM((uint8_t*)src.get(), &disasm);
		if (disasm.flags & F_ERROR)
			return false;

		return true;
	} // Whilst the function is exception-free, it is critical for the whole framework to use exceptions rather than this function

	// Returns the length of the code, executes until instructions size < minLength
	inline size_t GetByteCodeLength(uint8_t* src, size_t minLength)
	{
		hde_s disasm = { 0 };
		size_t readOffs = 0;
		size_t size = 0;

		while (size < minLength)
		{
			HDE_DISASM(src + readOffs, &disasm);
			CHECK_ERROR(disasm);

			disasm.len = (uint8_t)HdeCheckOffsetFor(&disasm);

			size += disasm.len;
			readOffs += disasm.len;
		}

		return size;
	}

	[[deprecated("No support for passing nullptr into dst parameter!")]]
	inline size_t CreateTrampoline(uint8_t*, std::nullptr_t, size_t* = nullptr, size_t = -1);
	// Used to make a trampoline in dst, does not write into src
	// Returns the size of the trampoline without jump redirection, tramp_size is size of the trampoline including the jump instruction at the end to continue original code
	inline size_t CreateTrampoline(uint8_t* src, uint8_t* dst, size_t* tramp_size = nullptr, size_t length = -1)
	{
		hde_s disasm = { 0 };
		size_t writeOffs = 0;
		size_t readOffs = 0;

		// scoped_unprotect unprotect((size_t)src, 32); // unprotect the source memory so we can read and write to it safely
		// pretty sure that page is already available for reading, so commenting this out for now
		// we should also not use vp here, trampoline should be already allocated with write permission, just not to cause overhead
		// also, we should be fast here, VirtualProtect has an overhead
		// if you are reading this, use writing without virtual protect, we should be fast, not being a slowpoke

		size_t jmpInstruction = 0;
		if (length == -1)
		{
			jmpInstruction = GetJmpInstructionSize(src, dst);
		}
		else
		{
			jmpInstruction = length;
		}

		while (readOffs < jmpInstruction)
		{
			HDE_DISASM(src + readOffs, &disasm);
			CHECK_ERROR(disasm);

			uint8_t* p = src + readOffs;
			uint8_t* q = dst + writeOffs;

			if ((*p >= 0x70 && *p <= 0x7F) || (*p == 0x0F && (p[1] >= 0x80 && p[1] <= 0x8F)))
			{
				uintptr_t branchDest = GetBranchDestination(p);
#if SAFEHOOK_X64
				if (GetDistanceTypeSize(q + 6, branchDest) == sizeof(uint64_t))
				{
					size_t jmpSize = GetJmpInstructionSize(q + 2, branchDest);

					// Invert the condition code so it skips the long jump if FALSE
					uint8_t shortJccOpcode;
					if (*p == 0x0F)
					{
						// 0x0F 0x8x -> 0x7x, inverted via XOR 1
						shortJccOpcode = (*(p + 1) - 0x10) ^ 1;
					}
					else
					{
						// 0x7x -> inverted via XOR 1
						shortJccOpcode = *p ^ 1;
					}

					// 0: j!cc +jmpSize -> skips over the long jump to (q + 2 + jmpSize)
					WriteMemory<uint8_t>(q, shortJccOpcode, false);
					WriteMemory<uint8_t>(q + 1, (uint8_t)jmpSize, false);

					// 2: jmp branchDest -> executes only if original condition was TRUE
					MakeJMP(q + 2, branchDest, false);

					writeOffs += 2 + jmpSize;
				}
				else
#endif
				{
					WriteMemory<uint8_t>(q, 0x0F, false);
					WriteMemory<uint8_t>(q + 1, *p != 0x0F ? *p + 0x10 : p[1], false);

					WriteMemory<uint32_t>(q + 2, (uint32_t)MakeRelativeOffset(q, branchDest, 6), false);

					writeOffs += 6;
				}
			}
			else if (*p >= 0xE0 && *p <= 0xE3) // loop, jcxz
			{
				uintptr_t branchDest = GetBranchDestination(p); // should be safe to use, since the instruction is relative

				size_t jmpSize = GetJmpInstructionSize(q + disasm.len + 2, branchDest);

				memcpy(q, p, disasm.len); // copy the loop instruction

				*(q + disasm.len - 1) = 2; // skip over short jmp instruction

				MakeJMP(q + disasm.len, q + disasm.len + 2 + jmpSize, false);
				MakeJMP(q + disasm.len + 2, branchDest, false); // go to loop, if the loop is taken, offset allows us to do that

				writeOffs += disasm.len + jmpSize + 2;
			}
			else if (*p == 0x66 || *p == 0x67)
			{
				if (p[1] >= 0xE0 && p[1] <= 0xE3) // jcxz with address size prefix
				{
					uintptr_t branchDest = GetBranchDestination(p);

					size_t jmpSize = GetJmpInstructionSize(q + disasm.len + 2, branchDest);

					memcpy(q, p, disasm.len); // copy the loop instruction

					*(q + disasm.len - 1) = 2; // skip over short jmp instruction

					MakeJMP(q + disasm.len, q + disasm.len + 2 + jmpSize, false);
					MakeJMP(q + disasm.len + 2, branchDest, false); // go to loop, if the look is taken, offset allows us to do that

					writeOffs += disasm.len + jmpSize + 2;
				}
				else
				{
					memcpy(dst + writeOffs, src + readOffs, disasm.len);
					writeOffs += disasm.len;
				}
			}
			else if (*p == 0xE9 || *p == 0xE8 || *p == 0xEB) // jmp or call or jmp short
			{
				uintptr_t branchDest = GetBranchDestination(p);

#if SAFEHOOK_X64
				if (GetDistanceTypeSize(q + 5, branchDest) == sizeof(uint64_t))
				{
					WriteMemory<uint16_t>(q, *p == 0xE8 ? 0x15FF : 0x25FF, false); // call or jmp qword ptr
					WriteMemory<uint32_t>(q + 2, *p == 0xE8 ? 2 : 0, false);	   // RIP relative addressing

					if (*p == 0xE8) // call
					{
						WriteMemory<uint16_t>(q + 6, 0x08EB, false); // in case we return after our call we skip the 8 bytes of the pointer -> jmp +8
						WriteMemory<uint64_t>(q + 8, branchDest, false);

						writeOffs += 16;
					}
					else // jmp
					{
						WriteMemory<uint64_t>(q + 6, branchDest, false);

						writeOffs += 14;
					}
				}
				else
				{
					if (*p != 0xEB) // jmp or call
					{
						WriteMemory<uint8_t>(q, *p, false); // copy the jmp/call opcode
						WriteMemory<uint32_t>(q + 1, (uint32_t)MakeRelativeOffset(q, branchDest, 5), false);
					}
					else // jmp short
					{
						WriteMemory<uint8_t>(q, 0xE9, false); // convert to jmp long
						WriteMemory<uint32_t>(q + 1, (uint32_t)MakeRelativeOffset(q, branchDest, 5), false);
					}

					writeOffs += 5;
				}
#else
				if (*p != 0xEB) // jmp or call
				{
					WriteMemory<uint8_t>(q, *p, false); // copy the jmp/call opcode
					WriteMemory<uint32_t>(q + 1, (uint32_t)MakeRelativeOffset(q, branchDest, 5), false);
				}
				else // jmp short
				{
					WriteMemory<uint8_t>(q, 0xE9, false); // convert to jmp long
					WriteMemory<uint32_t>(q + 1, (uint32_t)MakeRelativeOffset(q, branchDest, 5), false);
				}

				writeOffs += 5;
#endif
			}
#if SAFEHOOK_X64
			else if (disasm.flags & F_MODRM && (disasm.modrm & 0xC7) == 0x05) // RIP relative addressing only for x64
			{
				int32_t oldDisp = (int32_t)disasm.disp.disp32;

				uint64_t absTarget = (uint64_t)(p + disasm.len + oldDisp);
				int64_t newDisp = (int64_t)absTarget - (int64_t)(uint64_t)(q + disasm.len);

				uint8_t immSize = 0;
				if (disasm.flags & F_IMM8)       immSize = 1;
				else if (disasm.flags & F_IMM16) immSize = 2;
				else if (disasm.flags & F_IMM32) immSize = 4;
				else if (disasm.flags & F_IMM64) immSize = 8;

				if (newDisp > INT32_MAX || newDisp < INT32_MIN)
				{
					uint8_t regField = (disasm.modrm >> 3) & 0x07;
					bool rexR = (disasm.rex & 0x04) != 0;
					uint8_t fullReg = (rexR ? 8 : 0) | regField;

					// Pick scratch register: RAX (0) or RCX (1)
					// Avoid the register modified/read in the reg field
					uint8_t scratchReg = (fullReg == 0) ? 1 : 0;

					// push scratchReg (0x50 + scratchReg)
					WriteMemory<uint8_t>(dst + writeOffs++, 0x50 + scratchReg, false);

					// mov scratchReg, absTarget (REX.W + 0xB8+reg + 8-byte imm)
					WriteMemory<uint8_t>(dst + writeOffs++, 0x48, false);
					WriteMemory<uint8_t>(dst + writeOffs++, 0xB8 + scratchReg, false);
					WriteMemory<uint64_t>(dst + writeOffs, absTarget, false);
					writeOffs += 8;

					// Copy instruction bytes up to ModR/M
					// dispOffset is where disp32 started
					uint32_t dispOffset = disasm.len - immSize - 4;
					uint32_t modrmOffset = dispOffset - 1;

					// Copy prefixes and opcodes before ModR/M
					uint8_t* instrStart = dst + writeOffs;
					memcpy(instrStart, src + readOffs, modrmOffset);
					writeOffs += modrmOffset;

					// Ensure REX.B is 0 so scratchReg maps to RAX (0) or RCX (1), not R8/R9
					if (disasm.rex)
					{
						for (uint32_t k = 0; k < modrmOffset; ++k)
						{
							uint8_t b = instrStart[k];
							if (b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
								b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65)
								continue;
							if ((b & 0xF0) == 0x40)
								instrStart[k] &= ~0x01;
							break;
						}
					}

					// Rewrite ModR/M byte: keep 'reg' (bits 3-5), clear mod (bits 6-7), set r/m to scratchReg
					uint8_t newModRM = (disasm.modrm & 0x38) | (scratchReg & 0x07);
					WriteMemory<uint8_t>(dst + writeOffs++, newModRM, false);

					// Copy immediate if present (skipping the original 4-byte disp)
					if (immSize > 0)
					{
						uint32_t immSrcOffset = disasm.len - immSize;
						memcpy(dst + writeOffs, src + readOffs + immSrcOffset, immSize);
						writeOffs += immSize;
					}

					// pop scratchReg (0x58 + scratchReg)
					WriteMemory<uint8_t>(dst + writeOffs++, 0x58 + scratchReg, false);
				}
				else
				{
					uint8_t immSize = 0;
					memcpy(dst + writeOffs, src + readOffs, disasm.len);
					switch (disasm.flags & (F_IMM8 | F_IMM16 | F_IMM32 | SAFEHOOK_BY_ARCH(0, F_IMM64)))
					{
						case F_IMM8:
							immSize = 1;
							break;
						case F_IMM16:
							immSize = 2;
							break;
						case F_IMM32:
							immSize = 4;
							break;
						case F_IMM64:
							immSize = 8;
							break;
						default:
							break;
					}

					uint32_t dispOffset = disasm.len - immSize - 4;

					*(int32_t*)(q + dispOffset) = (int32_t)newDisp;

					writeOffs += disasm.len;
				}
			}
#endif
			else
			{
				memcpy(dst + writeOffs, src + readOffs, disasm.len);
				writeOffs += disasm.len;
			}
			readOffs += disasm.len;
		}

		MakeJMP(dst + writeOffs, src + readOffs, false); // jmp back to the original routine after the overwritten bytes

		size_t noJumpSize = writeOffs;

		writeOffs += GetJmpInstructionSize(dst + writeOffs, src + readOffs);

		if (tramp_size)
			*tramp_size = writeOffs;

		return noJumpSize;
	}

	class cTrackHook
	{
	protected:
		void* m_hook;
		cTrackHook* m_next;

	public:
		cTrackHook(void* hook, cTrackHook* next) : m_hook(hook), m_next(next) {}

		virtual ~cTrackHook() {}

		friend void CleanupHooks();
	};

	class cTrackHookHook : public cTrackHook
	{
	public:
		cTrackHookHook(class Hook* hook, cTrackHook* next) : cTrackHook(hook, next) {}

		virtual ~cTrackHookHook()
		{
			if (m_hook)
			{
				class Hook* hook = (class Hook*)m_hook;
				((void(__thiscall*)(class Hook*)) * *(void***)hook)(hook);
			}
		}
	};

	class cTrackHookMidAsmHook : public cTrackHook
	{
	public:
		cTrackHookMidAsmHook(class MidAsmHook* hook, cTrackHook* next) : cTrackHook(hook, next) {}

		virtual ~cTrackHookMidAsmHook()
		{
			if (m_hook)
			{
				class MidAsmHook* hook = (class MidAsmHook*)m_hook;
				((void(__thiscall*)(class MidAsmHook*)) * *(void***)hook)(hook);
			}
		}
	};

	class cTrackHookInlineHook : public cTrackHook
	{
	public:
		cTrackHookInlineHook(class InlineHook* hook, cTrackHook* next) : cTrackHook(hook, next) {}

		virtual ~cTrackHookInlineHook()
		{
			if (m_hook)
			{
				class InlineHook* hook = (class InlineHook*)m_hook;
				((void(__thiscall*)(class InlineHook*)) * *(void***)hook)(hook); // hacky
			}
		}
	};

	inline cTrackHook* g_trackHooks = nullptr;

	// This would cleanup every hook that was created, thus forceful shutting down is easier
	inline void CleanupHooks()
	{
		while (g_trackHooks)
		{
			cTrackHook* pNext = g_trackHooks->m_next;
			delete g_trackHooks;
			g_trackHooks = pNext;
		}
	}

	// InlineHook class is used to create a specific type of hooks(code cave, written in assembly), usually is written in assembly to modify registers, stack and or to call a function
	// Lighter than MidAsmHook, less flexible, but faster and easier to use
	class InlineHook
	{
		uint8_t* m_target;
		uint8_t* m_hook;

		// The structure of a trampoline(explained in Auto Assembler scripting):
		// memHook: 
		// original code (copied from target)
		// jmp exit
		// trampolineEntry:
		// jmp hook					// just make sure to jmp into the m_exit or m_trampoline
		// target:
		// jmp trampolineEntry
		// exit:
	public:
		uint8_t* m_trampoline;		// -> original code, use if you don't include the original code in the hook itself, or if you want to continue execution to the original code
		uint8_t* m_trampolineEntry; // -> your hook, points to the jmp to your hook
		uint8_t* m_exit;			// -> points to the jmp at the end of trampoline, use to exit the hook without executing the code that was overwritten by a jmp instruction
	private:
		scoped_backup m_originalBytes;
		size_t m_coveredSize;
		struct
		{
			union
			{
				struct
				{
					uint32_t bEnabled : 1;
					uint32_t bTrampolineCreated : 1;
				};
				uint32_t i32;
			};
		};
	public:
		InlineHook()
		{
			i32 = 0;
			m_target = m_hook = m_trampoline = m_trampolineEntry = m_exit = nullptr;
			m_coveredSize = 0;
		}

		void Create(void *pTarget, void *pHook, bool activate = true, size_t coverSize = 0)
		{
			if (!pTarget || !pHook)
				SAFEHOOK_THROW("Target and hook addresses cannot be null!");

			m_target = (unsigned char*)pTarget;
			m_hook = (unsigned char*)pHook;

			if (!coverSize)
				coverSize = SAFEHOOK_BY_ARCH(5, 14);

			size_t size = GetByteCodeLength(m_target, coverSize);
			m_originalBytes.store(pTarget, size);

			size_t trampSize = GetTrampolineSize(m_target);

#if SAFEHOOK_X64
			m_trampoline = (unsigned char*)g_pageController.allocNear(m_target, trampSize + 14);
#else
			m_trampoline = (unsigned char*)g_pageController.alloc(trampSize + coverSize + 10);
#endif

			if (!m_trampoline)
				SAFEHOOK_THROW("Failed to allocate memory for trampoline!");

			if (coverSize)
				m_coveredSize = size;
			else
				m_coveredSize = size;

			size_t noJmpSize = 0;

			try
			{
				noJmpSize = CreateTrampoline(m_target, m_trampoline, &trampSize, coverSize ? coverSize : -1);

				m_trampolineEntry = m_trampoline + trampSize;
				MakeJMP(m_trampolineEntry, m_hook, false);
			}
			catch (const SafeHook::Exception& e)
			{
				SafeHook::SilentReport("Failed to create trampoline for inline hook! Reason below:\n");
				SafeHook::ReportException(e);
				return;
			}
			catch (...)
			{
				SafeHook::SilentReport("Failed to create trampoline for inline hook! Reason unknown.\n");
				return;
			}
			bTrampolineCreated = true;

			m_exit = m_trampoline + noJmpSize; // now should be directing right into jmp retAddress

			g_trackHooks = new cTrackHookInlineHook(this, g_trackHooks);

			if (activate)
				Enable();
		}

		InlineHook(void* pTarget, void* pHook, size_t coverSize = 0) : InlineHook()
		{
			try
			{
				Create(pTarget, pHook, true, coverSize);
			}
			catch (const SafeHook::Exception& e)
			{
				SafeHook::SilentReport("Failed to create inline hook! Reason below:\n");
				SafeHook::ReportException(e);
			}
			catch (...)
			{
				SafeHook::SilentReport("Failed to create inline hook! Reason unknown.\n");
			}
		}

		void Enable()
		{
			if (!SafeHook::SafeAddress(m_target).IsValid())
				return;

			if (bEnabled || !bTrampolineCreated)
				return;

			SyncLock([&](Vector<DWORD>& threadIds)
			{
				MakeNOP(m_target, m_coveredSize);

				MakeJMP(m_target, m_trampolineEntry);

				FlushInstructionCache(GetCurrentProcess(), m_target, m_coveredSize);

				RedirectThreads(threadIds, m_target, m_coveredSize, m_trampolineEntry);
			});

			bEnabled = true;
		}

		void Disable()
		{
			if (!SafeHook::SafeAddress(m_target).IsValid())
				return;

			if (!bEnabled || !bTrampolineCreated)
				return;

			SyncLock([&](Vector<DWORD>& threadIds)
			{
				m_originalBytes.restore(false); // Must ensure that address is valid
				FlushInstructionCache(GetCurrentProcess(), m_target, m_coveredSize);

				RedirectThreads(threadIds, m_trampolineEntry, m_coveredSize, m_target);
			});

			bEnabled = false;
		}

		~InlineHook()
		{
			Disable();

			if (m_trampoline)
			{
				g_pageController.release(m_trampoline);
				m_trampoline = nullptr;
			}

			m_target = m_hook = m_exit = nullptr;
			i32 = 0;
		}

		virtual void OnDestruct()
		{
			this->~InlineHook();
		}
	};

	// Hook class is used to create a hook that redirects the execution flow from a target function to a hook function, while also providing a possibility to call the original function
	// Easy to use, but less flexible, serves as a simple redirector
	class Hook
	{
		uint8_t* m_target;
		uint8_t* m_hook;
		uint8_t* m_trampolineEntry; // entry point for the code redirection
		size_t m_trampolineSize;

		struct
		{
			union
			{
				struct
				{
					uint32_t bEnabled : 1;
					uint32_t bTrampolineCreated : 1;
					uint32_t bTrampolineLinked : 1;
				};
				uint32_t i32;
			};
		} m_state;
		uint8_t* m_trampoline;
		scoped_backup m_originalBytes;

		void CreateTrampoline()
		{
			if (!m_state.bTrampolineCreated)
			{
				size_t trampolineSize = GetTrampolineSize(m_target);
				// scary thing here is that original function code might be 3-4 bytes long, and knowing how sections are operated, we might end up spoiling the next function's code if we are working with no alignment code
				size_t originalSize = GetByteCodeLength(m_target, 5);
				m_originalBytes.store(m_target, originalSize); // try relative first

				void* pPage = SAFEHOOK_BY_ARCH(g_pageController.alloc(trampolineSize + 5 * 2), g_pageController.allocNear(m_target, trampolineSize + 14 * 2)); // 14 to be certain for x64 and x86
#if SAFEHOOK_X64
				if (!pPage) // allocating near failed, and now we will just try far jmp indirect, FUCK!
				{
					m_originalBytes.clear();
					originalSize = GetByteCodeLength(m_target, 14);
					m_originalBytes.store(m_target, originalSize); // yay, 14 bytes

					pPage = g_pageController.alloc(trampolineSize + 14 * 2);
				}
#endif
				m_trampoline = (unsigned char*)pPage;
				if (pPage)
				{
					SafeHook::CreateTrampoline(m_target, m_trampoline, &m_trampolineSize, originalSize);

					m_trampolineEntry = m_trampoline + m_trampolineSize;

					MakeJMP(m_trampolineEntry, m_hook, false);

					m_state.bTrampolineCreated = true;
				}
				else
				{
					SAFEHOOK_THROW("Failed to allocate memory for trampoline!");
				}
			}
		}

	public:
		Hook()
		{
			m_target = m_hook = m_trampoline = nullptr;
			m_trampolineSize = m_state.i32 = 0;
		}

		void Create(void* pTarget, void* pHook, bool bEnable = true, void** pOriginal = nullptr)
		{
			try
			{
				if (!pTarget || !pHook)
					SAFEHOOK_THROW("Target and hook addresses cannot be null!");

				m_target = (unsigned char*)pTarget;
				m_hook = (unsigned char*)pHook;
				CreateTrampoline();

				if (pOriginal)
				{
					assert(*pOriginal == nullptr && "pOriginal must be nullptr");
					// you must pass it as `(void**)&pOriginal`, not `&pOriginal`, `(void*)pOriginal` nor `pOriginal`, passing not as intended may lead to a nullified pointer to a original, which would cause access violation at 0
					*pOriginal = m_trampoline;
				}

				if (bEnable)
					Enable();

				g_trackHooks = new cTrackHookHook(this, g_trackHooks);
			}
			catch (const SafeHook::Exception& e)
			{
				SafeHook::SilentReport("Failed to create hook! Reason below:\n");
				SafeHook::ReportException(e);
			}
			catch (...)
			{
				SafeHook::SilentReport("Failed to create hook! Reason unknown.\n");
			}
		}

		void Create(void* pTarget, void* pHook, void** pOriginal)
		{
			try
			{
				if (!pTarget || !pHook)
					SAFEHOOK_THROW("Target and hook addresses cannot be null!");

				m_target = (unsigned char*)pTarget;
				m_hook = (unsigned char*)pHook;
				CreateTrampoline();
				if (pOriginal)
				{
					assert(*pOriginal == nullptr && "pOriginal must be nullptr");
					// you must pass it as `(void**)&pOriginal`, not `&pOriginal`, `(void*)pOriginal` nor `pOriginal`, passing not as intended may lead to a nullified pointer to a original, which would cause access violation at 0
					*pOriginal = m_trampoline;
				}

				Enable();

				g_trackHooks = new cTrackHookHook(this, g_trackHooks);
			}
			catch (const SafeHook::Exception& e)
			{
				SafeHook::SilentReport("Failed to create hook! Reason below:\n");
				SafeHook::ReportException(e);
			}
			catch (...)
			{
				SafeHook::SilentReport("Failed to create hook! Reason unknown.\n");
			}
		}

		Hook(void* pTarget, void* pHook, bool bEnable = true, void** pOriginal = nullptr) : Hook()
		{
			try 
			{
				Create(pTarget, pHook, bEnable, pOriginal);
			}
			catch (const SafeHook::Exception& e)
			{
				SafeHook::SilentReport("Failed to create hook! Reason below:\n");
				SafeHook::ReportException(e);
			}
			catch (...)
			{
				SafeHook::SilentReport("Failed to create hook! Reason unknown.\n");
			}
		}

		Hook(void* pTarget, void* pHook, void** pOriginal) : Hook()
		{
			try
			{
				Create(pTarget, pHook, pOriginal);
			}
			catch (const SafeHook::Exception& e)
			{
				SafeHook::SilentReport("Failed to create hook! Reason below:\n");
				SafeHook::ReportException(e);
			}
			catch (...)
			{
				SafeHook::SilentReport("Failed to create hook! Reason unknown.\n");
			}
		}

		bool valid() const { return CheckValidAddress(m_target) && m_hook && m_state.bTrampolineCreated; }
		bool enabled() const { return m_state.bEnabled; } // in case you want to use bool toggle storage for this without declaring a new variable

		void Enable()
		{
			if (m_state.bTrampolineCreated && !m_state.bTrampolineLinked)
			{
				SyncLock([&](Vector<DWORD>& threadIds)
				{
					scoped_unprotect unprotect(m_target, m_originalBytes.size);

					MakeJMP(m_target, m_trampolineEntry, false);
					FlushInstructionCache(GetCurrentProcess(), m_target, m_originalBytes.size);

					RedirectThreads(threadIds, m_target, m_originalBytes.size, m_trampolineEntry);
				});

				m_state.bTrampolineLinked = true;
				m_state.bEnabled = true;
			}
		}

		void Disable()
		{
			if (m_state.bTrampolineCreated && m_state.bTrampolineLinked)
			{
				SyncLock([&](Vector<DWORD>& threadIds)
				{
					m_originalBytes.restore(false); // Must ensure that address is valid
					FlushInstructionCache(GetCurrentProcess(), m_target, m_originalBytes.size);

					RedirectThreads(threadIds, m_trampolineEntry, m_originalBytes.size, m_target);
				});

				m_state.bTrampolineLinked = false;
				m_state.bEnabled = false;
			}
		}

		// needs to be handled with try/catch block
		void SafeEnable()
		{
			if (!valid())
				SAFEHOOK_REPORT_HERE("Hook is not valid!");

			Enable();
		}

		// needs to be handled with try/catch block
		void SafeDisable()
		{
			if (!valid())
				SAFEHOOK_REPORT_HERE("Hook is not valid!");

			Disable();
		}

		~Hook()
		{
			if (valid())
				Disable();

			g_pageController.release(m_trampoline);

			m_trampoline = nullptr;
			m_target = m_hook = nullptr;
			m_trampolineSize = 0;
			m_state.i32 = 0;
		}

		virtual void OnDestruct()
		{
			this->~Hook();
		}
	};

#if SAFEHOOK_X64
	union REG
	{
		unsigned __int64 i64;
		unsigned int i32;
		unsigned short i16;
		unsigned char i8;

		float f32;
		double f64;

		unsigned char* pi8;
		unsigned short* pi16;
		unsigned int* pi32;
		unsigned __int64* pi64;

		float* pf32;
		double* pf64;

		// methods used for moving value with zero extension
		SAFEHOOK_FORCEINLINE void Set(unsigned char i8)
		{
			i64 = 0LL;
			this->i8 = i8;
		}
		SAFEHOOK_FORCEINLINE void Set(unsigned short i16)
		{
			i64 = 0LL;
			this->i16 = i16;
		}
		SAFEHOOK_FORCEINLINE void Set(unsigned int i32)
		{
			i64 = 0LL;
			this->i32 = i32;
		}
		SAFEHOOK_FORCEINLINE void Set(unsigned __int64 i64) { this->i64 = i64; }
		SAFEHOOK_FORCEINLINE void Set(float f32)
		{
			i64 = 0LL;
			this->f32 = f32;
		}
		SAFEHOOK_FORCEINLINE void Set(double f64) { this->f64 = f64; } // we don't have to clear out i64, already replaced by f64
	};
#else
	union REG
	{
		unsigned int i32;
		unsigned short i16;
		unsigned char i8;

		float f32;

		unsigned char* pi8;
		unsigned short* pi16;
		unsigned int* pi32;

		float* pf32;

		// methods used for moving value with zero extension
		SAFEHOOK_FORCEINLINE void Set(unsigned char i8)
		{
			i32 = 0;
			this->i8 = i8;
		}
		SAFEHOOK_FORCEINLINE void Set(unsigned short i16)
		{
			i32 = 0;
			this->i16 = i16;
		}
		SAFEHOOK_FORCEINLINE void Set(unsigned int i32) { this->i32 = i32; }
		SAFEHOOK_FORCEINLINE void Set(float f32) { this->f32 = f32; }
	};
#endif

	union FLAGS
	{
		unsigned short i16;
		struct
		{
			unsigned short CF : 1;	 // Carry Flag
			unsigned short BRKI : 1; // I/O Trap, always 1 on all other x86 processors
			unsigned short PF : 1;	 // Parity Flag
			unsigned short Reserved1 : 1;
			unsigned short AF : 1; // Auxiliary Carry Flag
			unsigned short Reserved2 : 1;
			unsigned short ZF : 1; // Zero Flag
			unsigned short SF : 1; // Sign Flag

			unsigned short TF : 1;	 // Trap Flag
			unsigned short IF : 1;	 // Interrupt Enable Flag
			unsigned short DF : 1;	 // Direction Flag
			unsigned short OF : 1;	 // Overflow Flag
			unsigned short IOPL : 2; // I/O Privilege Level
			unsigned short NT : 1;	 // Nested Task Flag
			unsigned short MD : 1;	 // Mode Flag
		};
	};

	union EFLAGS
	{
		unsigned int i32;
		struct
		{
			unsigned int CF : 1;   // Carry Flag
			unsigned int BRKI : 1; // I/O Trap, always 1 on all other x86 processors
			unsigned int PF : 1;   // Parity Flag
			unsigned int Reserved1 : 1;
			unsigned int AF : 1; // Auxiliary Carry Flag
			unsigned int Reserved2 : 1;
			unsigned int ZF : 1; // Zero Flag
			unsigned int SF : 1; // Sign Flag

			unsigned int TF : 1;   // Trap Flag
			unsigned int IF : 1;   // Interrupt Enable Flag
			unsigned int DF : 1;   // Direction Flag
			unsigned int OF : 1;   // Overflow Flag
			unsigned int IOPL : 2; // I/O Privilege Level
			unsigned int NT : 1;   // Nested Task Flag
			unsigned int MD : 1;   // Mode Flag

			unsigned int RF : 1;  // Resume Flag
			unsigned int VM : 1;  // Virtual 8086 Mode
			unsigned int AC : 1;  // Alignment Check
			unsigned int VIF : 1; // Virtual Interrupt Flag
			unsigned int VIP : 1; // Virtual Interrupt Pending
			unsigned int ID : 1;  // Can use CPUID instruction
			unsigned int Reserved : 8;

			unsigned int AESSCH : 1; // AES Key schedule loaded flag
			unsigned int AI : 1;	 // Alternative Instruction Set
		};
	};

#if SAFEHOOK_X64
	union RFLAGS
	{
		unsigned long long i64;
		struct
		{
			unsigned long long CF : 1;	 // Carry Flag
			unsigned long long BRKI : 1; // I/O Trap, always 1 on all other x86 processors
			unsigned long long PF : 1;	 // Parity Flag
			unsigned long long Reserved1 : 1;
			unsigned long long AF : 1; // Auxiliary Carry Flag
			unsigned long long Reserved2 : 1;
			unsigned long long ZF : 1; // Zero Flag
			unsigned long long SF : 1; // Sign Flag

			unsigned long long TF : 1;	 // Trap Flag
			unsigned long long IF : 1;	 // Interrupt Enable Flag
			unsigned long long DF : 1;	 // Direction Flag
			unsigned long long OF : 1;	 // Overflow Flag
			unsigned long long IOPL : 2; // I/O Privilege Level
			unsigned long long NT : 1;	 // Nested Task Flag
			unsigned long long MD : 1;	 // Mode Flag

			unsigned long long RF : 1;	// Resume Flag
			unsigned long long VM : 1;	// Virtual 8086 Mode
			unsigned long long AC : 1;	// Alignment Check
			unsigned long long VIF : 1; // Virtual Interrupt Flag
			unsigned long long VIP : 1; // Virtual Interrupt Pending
			unsigned long long ID : 1;	// Can use CPUID instruction
			unsigned long long Reserved : 8;

			unsigned long long AESSCH : 1; // AES Key schedule loaded flag
			unsigned long long AI : 1;	   // Alternative Instruction Set

			unsigned long long Reserved32 : 32; // Reserved bits for 64-bit mode
		};
	};
#endif
#if SAFEHOOK_X64
	SAFEHOOK_FORCEINLINE RFLAGS GetFlags()
	{
		__declspec(allocate(".text")) static char fnc[] = {0x9Ci8, 0x48i8, 0x31i8, 0xC0i8, 0x48i8, 0x8Bi8, 0x04i8, 0x24i8, 0x9Di8, 0xC3i8}; // pushfq; xor rax, rax; mov rax, [rsp]; popfq; ret

		return ((RFLAGS(__fastcall*)())(void*)fnc)();
	}

	SAFEHOOK_FORCEINLINE void SetFlags(RFLAGS flags)
	{
		__declspec(allocate(".text")) static char fnc[] = { 0x9Ci8, 0x48i8, 0x89i8, 0x0Ci8, 0x24i8, 0x9Di8, 0xC3i8 }; // pushfq; mov [rsp], rcx; popfq; ret

		return ((void(__fastcall*)(unsigned long long))(void*)fnc)(flags.i64);
	}
#else
	SAFEHOOK_FORCEINLINE EFLAGS GetFlags()
	{
		__declspec(allocate(".text")) static char fnc[] = { 0x9Ci8, 0x31i8, 0xC0i8, 0x8Bi8, 0x04i8, 0x24i8, 0x9Di8, 0xC3i8 }; // pushfd; xor eax, eax; mov eax, [esp]; popfd; ret

		return ((EFLAGS(__cdecl*)())(void*)fnc)();
	}

	SAFEHOOK_FORCEINLINE void SetFlags(EFLAGS flags)
	{
		__declspec(allocate(".text")) static char fnc[] = { 0x9Ci8, 0x89i8, 0x0Ci8, 0x24i8, 0x9Di8, 0xC3i8 }; // pushfd; mov [esp], ecx; popfd; ret

		return ((void(__fastcall*)(int))(void*)fnc)(flags.i32);
	}
#endif
	typedef struct FPUREG
	{
	private: // we shouldn't be really exposed to "internals" so let's just hide it and provide a way to convert to/from double, which is what most people would want to use
		unsigned long long Mantissa;
		unsigned short ExponentSign;
		char Reserved[6];

	private:
		double toDouble() const
		{
			unsigned short exp = ExponentSign & 0x7FFF;
			int sign = ExponentSign & 0x8000 ? -1 : 1;
			unsigned long long mantissa = Mantissa;

			if (exp == 0 && mantissa == 0)
				return 0.0 * sign;

			int realExp = exp - 16383; // 16383 is the bias for 80-bit extended precision

			double fraction = (double)mantissa / (double)(1ULL << 63); // The mantissa is effectively a fixed-point number with an implicit leading 1, so we divide by 2^63 to get the fractional part

			return sign * ldexp(fraction, realExp); // ldexp is used to compute fraction * 2^realExp efficiently and accurately
		}

#if !defined(_MSC_VER)
		// more precision
		long double toLongDouble() const
		{
			unsigned short exp = ExponentSign & 0x7FFF;
			int sign = ExponentSign & 0x8000 ? -1 : 1;
			unsigned long long mantissa = Mantissa;

			if (exp == 0 && mantissa == 0)
				return 0.0L * sign;

			int realExp = exp - 16383;

			long double fraction = (long double)mantissa / (long double)(1ULL << 63);

			return sign * ldexpl(fraction, realExp);
		}

#endif
		void setDouble(double x)
		{
			memset(this, 0, sizeof(FPUREG));

			if (x == 0.0)
			{
				if (signbit(x))
					ExponentSign = 0x8000;

				return;
			}

			int exp;

			double frac = frexp(abs(x), &exp); // breaks x into its binary significand (frac) and an integral exponent for 2 (exp), such that x = frac * 2^exp

			frac *= 2.0;
			exp -= 1;

			uint16_t sign = signbit(x) ? 0x8000 : 0;
			uint16_t biasedExp = (uint16_t)(exp + 16383); // add the bias for 80-bit extended precision
			ExponentSign = sign | biasedExp;

			Mantissa = (unsigned long long)(frac * (double)(1ULL << 63)); // convert the fractional part to the fixed-point representation used in the mantissa
		}

		// Microsoft are jerks for not supporting long double and instead treat it as simple double
#if !defined(_MSC_VER)
		// more precision
		void setLongDouble(long double x)
		{
			memset(this, 0, sizeof(FPUREG));

			if (x == 0.0L)
			{
				if (signbit(x))
					ExponentSign = 0x8000;

				return;
			}

			int exp;

			long double frac = frexpl(abs(x), &exp);

			frac *= 2.0L;
			exp -= 1;

			uint16_t sign = signbit(x) ? 0x8000 : 0;
			uint16_t biasedExp = (uint16_t)(exp + 16383);
			ExponentSign = sign | biasedExp;

			Mantissa = (unsigned long long)(frac * (long double)(1ULL << 63));
		}
#endif
	public:
#if defined(_MSC_VER) // prefer long double for non-MSVC compilers, since MSVC doesn't support it properly
		operator double() const { return toDouble(); }
#else
		operator long double() const { return toLongDouble(); }
#endif
		// operator float() const { return (float)toDouble(); } // use double instead, compiler gets confused which one to use

		FPUREG() : Mantissa(0), ExponentSign(0) {}
#if defined(_MSC_VER)
		FPUREG(double x) { setDouble(x); }
#else
		FPUREG(long double x) { setLongDouble(x); }
#endif

#if defined(_MSC_VER)
		FPUREG& operator=(double x)
		{
			setDouble(x);
			return *this;
		}
		FPUREG& operator*=(double x)
		{
			setDouble(toDouble() * x);
			return *this;
		}
		FPUREG& operator/=(double x)
		{
			setDouble(toDouble() / x);
			return *this;
		}
		FPUREG& operator+=(double x)
		{
			setDouble(toDouble() + x);
			return *this;
		}
		FPUREG& operator-=(double x)
		{
			setDouble(toDouble() - x);
			return *this;
		}

		FPUREG operator*(double x) const
		{
			FPUREG result;
			result.setDouble(toDouble() * x);
			return result;
		}
		FPUREG operator/(double x) const
		{
			FPUREG result;
			result.setDouble(toDouble() / x);
			return result;
		}
		FPUREG operator+(double x) const
		{
			FPUREG result;
			result.setDouble(toDouble() + x);
			return result;
		}
		FPUREG operator-(double x) const
		{
			FPUREG result;
			result.setDouble(toDouble() - x);
			return result;
		}
#else
		FPUREG& operator=(long double x)
		{
			setLongDouble(x);
			return *this;
		}
		FPUREG& operator*=(long double x)
		{
			setLongDouble(toLongDouble() * x);
			return *this;
		}
		FPUREG& operator/=(long double x)
		{
			setLongDouble(toLongDouble() / x);
			return *this;
		}
		FPUREG& operator+=(long double x)
		{
			setLongDouble(toLongDouble() + x);
			return *this;
		}
		FPUREG& operator-=(long double x)
		{
			setLongDouble(toLongDouble() - x);
			return *this;
		}

		FPUREG& operator*(long double x) const
		{
			FPUREG result;
			result.setLongDouble(toLongDouble() * x);
			return result;
		}
		FPUREG& operator/(long double x) const
		{
			FPUREG result;
			result.setLongDouble(toLongDouble() / x);
			return result;
		}
		FPUREG& operator+(long double x) const
		{
			FPUREG result;
			result.setLongDouble(toLongDouble() + x);
			return result;
		}
		FPUREG& operator-(long double x) const
		{
			FPUREG result;
			result.setLongDouble(toLongDouble() - x);
			return result;
		}
#endif
	} FPUREG;

	typedef union
	{
		unsigned __int64 i64[2];
		unsigned int i32[4];
		unsigned short i16[8];
		unsigned char i8[16];

		float f32[4];
		double f64[2];
	} XMMREG;

	struct FPUx87SSE // 512 bytes
	{
		struct FPUUnit
		{
			unsigned short FCW;
			unsigned short FSW;
			unsigned char FTW;
			unsigned char Reserved1;
			unsigned short FOP;
#if SAFEHOOK_X86
			unsigned int FIP;
			unsigned int FCS;
			unsigned int FDP;
			unsigned int FDS;
#elif SAFEHOOK_X64
			unsigned long long FIP;
			unsigned long long FDP;
#endif
			unsigned int MXCSR;
			unsigned int MXCSR_MASK;

			FPUREG st[8];

			const FPUREG& GetLogicalRegister(int idx) const { return st[(GetTop() + idx) & 7]; }
			FPUREG& GetLogicalRegister(int idx) { return st[(GetTop() + idx) & 7]; }

			int GetTop() const { return (FSW >> 11) & 0x7; }
			int GetTag(int index) const
			{
				if (index < 0 || index > 7)
					return -1; // invalid index

				return (FTW >> (((GetTop() + index) & 7) * 2)) & 0x3;
			}

			bool IsValid(int index) const { return GetTag(index) == 0; } // valid
			bool IsZero(int index) const { return GetTag(index) == 1; } // +0.0, -0.0
			bool IsSpecial(int index) const { return GetTag(index) == 2; } // NaN, Infinity, Denormal
			bool IsEmpty(int index) const { return GetTag(index) == 3; } // empty
		} FPU;

		XMMREG xmm[16];

		static_assert(sizeof(FPUUnit) == 0xA0, "FPUUnit size mismatch!");

		char _padding[512 - 0xA0 - 16 * 16];
	};

	static_assert(sizeof(FPUx87SSE) == 512, "FPUx87SSE size mismatch!");

#if SAFEHOOK_X86
	typedef struct CTX
	{
		FPUx87SSE FPUandSSE;

		REG ebx;
		REG ecx;
		REG edx;
		REG esi;
		REG edi;
		REG saved_esp;
		REG ebp;

		REG& eax() { return *(REG*)(saved_esp.i32); }
		EFLAGS& eflags() { return *(EFLAGS*)(saved_esp.i32 + 4); }
		const REG esp() const { REG r; r.Set(saved_esp.i32 + 0xC); return r; } // you are not allowed to modify stack pointer

		XMMREG& xmm(int i _In_range_(0, 7)) { return FPUandSSE.xmm[i]; }
		FPUREG& st(int i _In_range_(-1, 7))
		{
			if (i == -1)
				return FPUandSSE.FPU.st[FPUandSSE.FPU.GetTop()];
			else
				return FPUandSSE.FPU.GetLogicalRegister(i);
		}

		uintptr_t& return_address() { return *(uintptr_t*)(saved_esp.i32 + 0x8); }
		void set_return_address(uintptr_t addr) { return_address() = addr; } // That's unless you want to modify the return address, would not be recommended for functions that have parameters that are saved on the stack
	} CTX;
#else
	typedef struct CTX
	{
		FPUx87SSE FPUandSSE;

		REG rbx;
		REG rcx;
		REG rdx;
		REG rsi;
		REG rdi;
		REG saved_rsp;
		REG rbp;
		REG r8;
		REG r9;
		REG r10;
		REG r11;
		REG r12;
		REG r13;
		REG r14;
		REG r15;

		REG& rax() { return *(REG*)(saved_rsp.i64); }
		RFLAGS& rflags() { return *(RFLAGS*)(saved_rsp.i64 + 8); }
		const REG rsp() const { REG r; r.Set(saved_rsp.i64 + 0x18); return r; } // you are not allowed to modify stack pointer

		XMMREG& xmm(int i _In_range_(0, 15)) { return FPUandSSE.xmm[i]; }
		FPUREG& st(int i _In_range_(-1, 7))
		{
			if (i == -1)
				return FPUandSSE.FPU.st[FPUandSSE.FPU.GetTop()];
			else
				return FPUandSSE.FPU.GetLogicalRegister(i);
		}

		uintptr_t& return_address() { return *(uintptr_t*)(saved_rsp.i64 + 0x10); }
		void set_return_address(uintptr_t addr) { return_address() = addr; }
	} CTX;
#endif
	// Can be used in cave or in mid-function hooking
	// If you can place it in instead of the opcode with 5 bytes length you won't need to use MidAsmHook(which uses trampoline for safety)
	class MidAsmHookUnsafe
	{
	private:
		scoped_backup original_cave_bytes;
		SafeAddress cave_address;
		unsigned char* hook_bytes = nullptr;

	public:
		MidAsmHookUnsafe() = default;

		MidAsmHookUnsafe(SafeAddress address_of_cave, void(__cdecl* hook_func)(CTX&))
		{
			cave_address = address_of_cave;
#if SAFEHOOK_X64
			hook_bytes = (unsigned char*)g_pageController.allocNear(cave_address, sizeof(asm_data) + g_JmpInstructionSize);
			if (!hook_bytes)
				hook_bytes = (unsigned char*)g_pageController.alloc(sizeof(asm_data) + g_JmpInstructionSize);
#else
			hook_bytes = (unsigned char*)g_pageController.alloc(sizeof(asm_data) + g_JmpInstructionSize); // allocate memory for the hook code and the jump back to the original function
#endif
			if (!hook_bytes)
				SAFEHOOK_THROW("Failed to allocate memory for hook bytes!");

			memcpy(hook_bytes, asm_data, sizeof(asm_data));
			MakeJMP(hook_bytes + sizeof(asm_data), hook_func, false);

			size_t callSize = 5;
#if SAFEHOOK_X64
			if (GetDistanceTypeSize(cave_address, hook_bytes) == sizeof(uint64_t))
				callSize = 16;
#endif
			original_cave_bytes.store(cave_address, callSize);
			MakeCALL(cave_address, hook_bytes);
		}

		~MidAsmHookUnsafe()
		{
			if (!hook_bytes) // if hook_bytes is nullptr, it might mean two things, wrapper does not want to restore the original bytes, or was not allocated at all
				original_cave_bytes.clear();

			if (hook_bytes)
			{
				g_pageController.release(hook_bytes);
				hook_bytes = nullptr;
			}

			cave_address = uintptr_t(0);
		}

		friend class MidAsmHook;
	};

	// MidAsmHook is a safer version of MidAsmHookUnsafe with a difference of using a trampoline to continue execution flow of the original code after the hook function is executed
	// Easy to use, flexible, but slower because all registers are preserved along with FPU and SSE registers
	class MidAsmHook
	{
	private:
		MidAsmHookUnsafe unsafe_hook;
		unsigned char* trampoline = nullptr;
		scoped_backup original_bytes;
		SafeHook::SafeAddress address;
	public:
		uintptr_t exit_address = 0;
	private:
		struct
		{
			union
			{
				struct
				{
					uint32_t bEnabled : 1;
					uint32_t bTrampolineCreated : 1;
					uint32_t bTrampolineLinked : 1;
					uint32_t bOriginalBytesStored : 1;
				};
				uint32_t i32;
			};
		};

		// Try to find a place to inject the trampoline
		// You cannot just put a trampoline in the middle of instruction and expect it to work
		SAFEHOOK_BY_ARCH(
			void handleTrampoline(uintptr_t _address, size_t& orig_size),
			void handleTrampoline(uintptr_t _address, size_t& orig_size, bool bTryAllocNear = true))
		{
			size_t guessedTrampSize = GetTrampolineSize(_address);
			constexpr size_t callReservedSize = SAFEHOOK_BY_ARCH(5, 16);
#if SAFEHOOK_X64
			if (bTryAllocNear)
			{
				trampoline = (unsigned char*)g_pageController.allocNear((void*)_address, callReservedSize + guessedTrampSize + g_JmpInstructionSize);
				orig_size = GetByteCodeLength((unsigned char*)_address, 5);
				if (!trampoline)
				{
					trampoline = (unsigned char*)g_pageController.alloc(callReservedSize + guessedTrampSize + g_JmpInstructionSize);
					orig_size = GetByteCodeLength((unsigned char*)_address, 14);
				}
			}
			else
#endif
			{
				trampoline = (unsigned char*)g_pageController.alloc(callReservedSize + guessedTrampSize + g_JmpInstructionSize);
				orig_size = GetByteCodeLength((unsigned char*)_address, 5);
			}
			if (!this->trampoline)
			{
				SAFEHOOK_THROW_FORMAT("Failed to allocate memory for %p!", (void*)_address);
			}

			MakeNOP(trampoline, callReservedSize, false);

			size_t trampSize = 0;
			size_t noJmpSize = CreateTrampoline((unsigned char*)_address, this->trampoline + callReservedSize, &trampSize, orig_size);

			exit_address = (uintptr_t)(this->trampoline + callReservedSize + noJmpSize);
		}

	public:
		MidAsmHook() = default;

		void Enable()
		{
			if (!address.IsValid())
				return;

			if (bEnabled || !bTrampolineCreated)
				return;

			SyncLock([&](Vector<DWORD>& threadIds)
			{
				size_t orig_size = original_bytes.size;

				{
					scoped_unprotect unprotect(address.get(), orig_size);

					memset((void*)address.get(), 0x90, orig_size);
				}

				MakeJMP(address, trampoline);
				bTrampolineLinked = true;

				RedirectThreads(threadIds, address.get(), orig_size, trampoline);
				FlushInstructionCache(GetCurrentProcess(), (void*)address.get(), orig_size);
			});

			bEnabled = true;
		}

		void Disable()
		{
			if (!address.IsValid())
				return;

			if (!bEnabled || !bTrampolineCreated)
				return;

			SyncLock([&](Vector<DWORD>& threadIds)
			{
				size_t orig_size = original_bytes.size;

				original_bytes.restore(false);
				FlushInstructionCache(GetCurrentProcess(), (void*)address.get(), orig_size);

				RedirectThreads(threadIds, trampoline, orig_size, address.get());

				bTrampolineLinked = false;
			});

			bEnabled = false;
		}

		MidAsmHook(SafeAddress _address, void(__cdecl* hook_func)(CTX&))
		{
			i32 = 0;
			address = _address;
			size_t orig_size = 0;
			try
			{
				handleTrampoline(_address.get(), orig_size);
			}
			SAFEHOOK_CATCH_RET(e);

			if (!trampoline)
				return;

			try
			{
				new (&unsafe_hook) MidAsmHookUnsafe(trampoline, hook_func);
			}
			SAFEHOOK_CATCH_RET(e);
			// we need to proceed with the "MidAsmHookUnsafe" before it is connected to the main routine, if we do it after, we might run into unhandled exception
			bTrampolineCreated = true;

			if (!bOriginalBytesStored)
			{
				original_bytes.store(_address.get(), orig_size);
				bOriginalBytesStored = true;
			}

			Enable();

			g_trackHooks = new cTrackHookMidAsmHook(this, g_trackHooks);

			// basically
			// call hook_wrapper
			// [original instructions]
			// exit_address: // you can use it to jump back straight to the original function without executing the original instructions
			// jmp original_func + original_instructions_size
		}

		~MidAsmHook()
		{
			Disable();

			g_pageController.release(unsafe_hook.hook_bytes);
			unsafe_hook.hook_bytes = nullptr; // Do not restore bytes for a wrapper

			if (trampoline)
			{
				g_pageController.release(trampoline);
				trampoline = nullptr; // everything else is handled by page controller
			}

			// unsafe_hook will automatically destruct itself
		}

		virtual void OnDestruct()
		{
			this->~MidAsmHook();
		}
	};

#if SAFEHOOK_TEST
	inline void TestPageController()
	{
		void* p = g_pageController.alloc(PageController::PAGE_SIZE);
		void* p2 = g_pageController.alloc(PageController::PAGE_SIZE); // generally two pages

		g_pageController.release(p); // check if the page controller can handle releasing pages correctly, tested only.. via debugging? Is this even a test? Maybe...
		g_pageController.release(p2);
	}
#endif

#undef CHECK_ERROR
}

#endif