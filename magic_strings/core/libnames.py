"""Well-known C library and Windows API function names.

Log messages such as ``"socket: %s"`` or ``"malloc() failed"`` usually name
the function that was *called*, not the function that prints the message.
The scorer lowers the score of candidate names found in this list.
"""

from __future__ import annotations

__all__ = ["COMMON_LIBRARY_FUNCTIONS", "is_common_library_function"]

COMMON_LIBRARY_FUNCTIONS: frozenset[str] = frozenset(
    """
    abort accept accept4 access alarm asprintf atexit atof atoi atol atoll bind brk bsearch calloc chdir
    chmod chown chroot clock clock_gettime close closedir closesocket connect creat dlclose dlerror dlopen
    dlsym dup dup2 dup3 epoll_create epoll_create1 epoll_ctl epoll_wait eventfd execl execle execlp execv
    execve execvp exit fchmod fchown fclose fcntl fdopen feof ferror fflush fgetc fgets fileno flock fopen
    fork fprintf fputc fputs fread free freeaddrinfo freopen fscanf fseek fstat fsync ftell ftruncate
    fwrite gai_strerror getaddrinfo getc getchar getcwd getenv gethostbyname gethostname getline getopt
    getopt_long getpeername getpid getppid getrlimit getsockname getsockopt gettimeofday getuid gmtime
    iconv iconv_open inet_addr inet_ntoa inet_ntop inet_pton inotify_add_watch inotify_init ioctl kill
    listen localtime longjmp lseek lstat malloc mbstowcs memchr memcmp memcpy memmem memmove memset mkdir
    mkstemp mktime mlock mmap mount mprotect mremap munmap nanosleep open openat opendir pclose perror pipe
    pipe2 poll popen posix_memalign prctl pread printf pthread_attr_init pthread_cond_signal
    pthread_cond_wait pthread_create pthread_detach pthread_join pthread_kill pthread_mutex_init
    pthread_mutex_lock pthread_mutex_unlock ptrace putc putchar puts pwrite qsort raise rand read readdir
    readlink readv realloc realpath recv recvfrom recvmsg remove rename rewind rmdir sbrk scanf sched_yield
    select sem_init sem_post sem_wait send sendfile sendmsg sendto setenv setgid setjmp setlocale
    setrlimit setsid setsockopt setuid setvbuf shm_open shmat shmget shutdown sigaction signal sigprocmask
    sleep snprintf socket socketpair sprintf srand sscanf stat statfs strcasecmp strcat strchr strcmp
    strcoll strcpy strcspn strdup strerror strftime strlen strncasecmp strncat strncmp strncpy strndup
    strnlen strpbrk strrchr strsep strspn strstr strtod strtok strtok_r strtol strtoll strtoul strtoull
    symlink sync syscall sysconf syslog system tcgetattr tcsetattr time timer_create tmpfile truncate
    umask umount uname ungetc unlink unsetenv usleep utime vfork vfprintf vprintf vsnprintf vsprintf wait
    waitpid wcscmp wcscpy wcslen wcstombs write writev
    AdjustTokenPrivileges CloseHandle ConnectNamedPipe CopyFileA CopyFileW CreateDirectoryA
    CreateDirectoryW CreateEventA CreateEventW CreateFileA CreateFileMappingA CreateFileMappingW
    CreateFileW CreateMutexA CreateMutexW CreateNamedPipeA CreateNamedPipeW CreatePipe CreateProcessA
    CreateProcessW CreateRemoteThread CreateServiceA CreateServiceW CreateThread CreateToolhelp32Snapshot
    CryptAcquireContextA CryptAcquireContextW DeleteFileA DeleteFileW DeviceIoControl DuplicateHandle
    ExitProcess ExitThread FindClose FindFirstFileA FindFirstFileW FindNextFileA FindNextFileW
    FreeLibrary GetCurrentProcess GetCurrentProcessId GetCurrentThreadId GetFileSize GetLastError
    GetModuleFileNameA GetModuleFileNameW GetModuleHandleA GetModuleHandleW GetProcAddress
    GetSystemInfo GetTickCount GetVersionExA GetVersionExW HeapAlloc HeapFree InternetConnectA
    InternetConnectW InternetOpenA InternetOpenUrlA InternetOpenUrlW InternetOpenW InternetReadFile
    IsDebuggerPresent LoadLibraryA LoadLibraryExA LoadLibraryExW LoadLibraryW LocalAlloc LocalFree
    MapViewOfFile MessageBoxA MessageBoxW MoveFileA MoveFileW OpenProcess OpenProcessToken
    OpenServiceA OpenServiceW Process32First Process32FirstW Process32Next Process32NextW
    ReadFile ReadProcessMemory RegCloseKey RegCreateKeyExA RegCreateKeyExW RegOpenKeyExA RegOpenKeyExW
    RegQueryValueExA RegQueryValueExW RegSetValueExA RegSetValueExW ResumeThread SetFilePointer
    SetFilePointerEx ShellExecuteA ShellExecuteExA ShellExecuteExW ShellExecuteW Sleep
    StartServiceA StartServiceW TerminateProcess UnmapViewOfFile VirtualAlloc VirtualAllocEx
    VirtualFree VirtualProtect VirtualProtectEx VirtualQuery WSACleanup WSAGetLastError WSAStartup
    WaitForMultipleObjects WaitForSingleObject WinExec WriteFile WriteProcessMemory
    """.split()
)


def is_common_library_function(name: object) -> bool:
    """True when ``name`` (ignoring leading underscores) is in :data:`COMMON_LIBRARY_FUNCTIONS`."""
    if not isinstance(name, str) or not name:
        return False
    return name in COMMON_LIBRARY_FUNCTIONS or name.lstrip("_") in COMMON_LIBRARY_FUNCTIONS
