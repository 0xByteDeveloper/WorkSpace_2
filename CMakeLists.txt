cmake_minimum_required(VERSION 3.16)
project(vmp-suite VERSION 1.0.0 LANGUAGES C CXX)

# ─────────────────────────────────────────────────────────────────────────────
# vmp-suite — VMProtect 3.5.1/3.9.4 aile çözümleme + unpack araç zinciri
#
# Tek kanonik ağaç (cpp_architecture.md, Faz 0-6). Kaynaklar:
#   - TEK_PROJE (Python, 163 test yeşil) → birebir C++ çevirisi
#   - kurtarılan kalkan/koz zinciri (V481-V529) → runtime/ + unpack/integrity
# Hedefler:
#   vmp_tool      — CLI (unpack | matris | kozcrc | info | selftest)
#   vmp_tests     — unit + integration + regression (ctest)
#   vmp_shield    — kalkan DLL (yalnız Windows; runtime/kalkan_v529c.c)
# Bağımlılıklar: liblzma (sistem), unicorn (yerel prefix ya da sistem)
# ─────────────────────────────────────────────────────────────────────────────

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra -Wno-unused-parameter)

# ── kok dizinler ─────────────────────────────────────────────────────────────
set(VMP_ROOT ${CMAKE_CURRENT_SOURCE_DIR})
set(VMP_SRC ${VMP_ROOT}/src)
set(VMP_INC ${VMP_ROOT}/include)
set(VMP_KB  ${VMP_ROOT}/knowledge)

# ── liblzma ──────────────────────────────────────────────────────────────────
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(LIBLZMA IMPORTED_TARGET GLOBAL liblzma)
endif()
if(LIBLZMA_FOUND)
  set(VMP_LZMA_HEDEF PkgConfig::LIBLZMA)
else()
  find_library(LZMA_LIB NAMES lzma REQUIRED)
  find_path(LZMA_INC NAMES lzma.h REQUIRED)
  add_library(lzma_imp UNKNOWN IMPORTED)
  set_target_properties(lzma_imp PROPERTIES
    IMPORTED_LOCATION ${LZMA_LIB}
    INTERFACE_INCLUDE_DIRECTORIES ${LZMA_INC})
  set(VMP_LZMA_HEDEF lzma_imp)
endif()

# ── unicorn (emulator; bulunamazsa emulator modülü stub'a düşer) ─────────────
set(UNICORN_HINT "" CACHE PATH "unicorn kurulum prefix'i (ör. work/deps/unicorn-install)")
find_path(UNICORN_INC NAMES unicorn/unicorn.h HINTS ${UNICORN_HINT}/include /usr/include)
find_library(UNICORN_LIB NAMES unicorn HINTS ${UNICORN_HINT}/lib /usr/lib)
if(UNICORN_INC AND UNICORN_LIB)
  message(STATUS "unicorn bulundu: ${UNICORN_LIB}")
  add_library(unicorn::unicorn UNKNOWN IMPORTED)
  set_target_properties(unicorn::unicorn PROPERTIES
    IMPORTED_LOCATION ${UNICORN_LIB}
    INTERFACE_INCLUDE_DIRECTORIES ${UNICORN_INC})
  set(VMP_HAVE_UNICORN ON)
else()
  message(WARNING "unicorn bulunamadı — emulator modülü STUB derlenecek (livestep kapalı)")
  set(VMP_HAVE_UNICORN OFF)
endif()

# ── zydis (gerçek x86/x86-64 disassembler; yoksa disasm modülü geri düşer) ───
set(ZYDIS_HINT "" CACHE PATH "zydis kurulum prefix'i (ör. work/deps/zydis-install)")
set(ZYCORE_HINT "" CACHE PATH "zycore kurulum prefix'i (boşsa ZYDIS_HINT kullanılır)")
if(NOT ZYCORE_HINT)
  set(ZYCORE_HINT ${ZYDIS_HINT})
endif()
find_path(ZYDIS_INC NAMES Zydis/Zydis.h HINTS ${ZYDIS_HINT}/include /usr/include)
find_library(ZYDIS_LIB NAMES Zydis HINTS ${ZYDIS_HINT}/lib /usr/lib /usr/lib/x86_64-linux-gnu)
find_path(ZYCORE_INC NAMES Zycore/Defines.h HINTS ${ZYCORE_HINT}/include ${ZYDIS_HINT}/include /usr/include)
find_library(ZYCORE_LIB NAMES Zycore HINTS ${ZYCORE_HINT}/lib ${ZYDIS_HINT}/lib /usr/lib /usr/lib/x86_64-linux-gnu)
if(ZYDIS_INC AND ZYDIS_LIB AND ZYCORE_INC AND ZYCORE_LIB)
  message(STATUS "zydis bulundu: ${ZYDIS_LIB} (+ ${ZYCORE_LIB}; zycore başlıkları ${ZYCORE_INC})")
  add_library(Zydis::Zydis UNKNOWN IMPORTED)
  set_target_properties(Zydis::Zydis PROPERTIES
    IMPORTED_LOCATION ${ZYDIS_LIB}
    INTERFACE_INCLUDE_DIRECTORIES "${ZYDIS_INC};${ZYCORE_INC}")
  add_library(Zycore::Zycore UNKNOWN IMPORTED)
  set_target_properties(Zycore::Zycore PROPERTIES
    IMPORTED_LOCATION ${ZYCORE_LIB})
  set(VMP_HAVE_ZYDIS ON)
else()
  message(WARNING "zydis bulunamadı — disasm modülü GERİ DÖNÜŞ modunda (talimat-doğrulama kapalı)")
  set(VMP_HAVE_ZYDIS OFF)
endif()

# ── kütüphane: vmp_core ──────────────────────────────────────────────────────
file(GLOB_RECURSE VMP_CORE_SRC
  ${VMP_SRC}/core/*.cpp
  ${VMP_SRC}/pe/*.cpp
  ${VMP_SRC}/analysis/*.cpp
  ${VMP_SRC}/unpack/*.cpp
  ${VMP_SRC}/vm/*.cpp
  ${VMP_SRC}/diagnostics/*.cpp
)
add_library(vmp_core STATIC ${VMP_CORE_SRC})
target_include_directories(vmp_core PUBLIC ${VMP_INC} ${VMP_ROOT})
target_link_libraries(vmp_core PUBLIC ${VMP_LZMA_HEDEF})
if(VMP_HAVE_ZYDIS)
  target_compile_definitions(vmp_core PUBLIC VMP_HAVE_ZYDIS=1)
  target_link_libraries(vmp_core PUBLIC Zydis::Zydis Zycore::Zycore)
else()
  target_compile_definitions(vmp_core PUBLIC VMP_HAVE_ZYDIS=0)
endif()
# Tier-S: StubEmulator (src/vm/xfers.cpp) unicorn'a ihtiyaç duyar —
# bulunamazsa dürüst stub'a düşer (vmp_core derlemesi asla kırılmaz)
if(VMP_HAVE_UNICORN)
  target_compile_definitions(vmp_core PUBLIC VMP_HAVE_UNICORN=1)
  target_link_libraries(vmp_core PUBLIC unicorn::unicorn)
else()
  target_compile_definitions(vmp_core PUBLIC VMP_HAVE_UNICORN=0)
endif()

# emulator (unicorn varsa gerçek, yoksa stub)
add_library(vmp_emulator STATIC ${VMP_SRC}/emulator/livestep.cpp)
target_include_directories(vmp_emulator PUBLIC ${VMP_INC} ${VMP_ROOT})
target_link_libraries(vmp_emulator PUBLIC vmp_core)
if(VMP_HAVE_UNICORN)
  target_compile_definitions(vmp_emulator PUBLIC VMP_HAVE_UNICORN=1)
  target_link_libraries(vmp_emulator PUBLIC unicorn::unicorn)
else()
  target_compile_definitions(vmp_emulator PUBLIC VMP_HAVE_UNICORN=0)
endif()

# ── CLI: vmp_tool ────────────────────────────────────────────────────────────
add_executable(vmp_tool ${VMP_SRC}/app/main.cpp)
target_link_libraries(vmp_tool PRIVATE vmp_core vmp_emulator)

# ── test paketi ──────────────────────────────────────────────────────────────
# tests/ dizini yoksa ya da boşsa vmp_tests hedefi ATLANIR — vmp_tool derlemesi
# asla kırılmaz (Faz-0 düzeltmesi: boş GLOB kaynağı add_executable'i patlatıyordu).
enable_testing()
file(GLOB VMP_TEST_SRC ${VMP_ROOT}/tests/*.cpp)
if(VMP_TEST_SRC)
  add_executable(vmp_tests ${VMP_TEST_SRC})
  target_link_libraries(vmp_tests PRIVATE vmp_core vmp_emulator)
  add_test(NAME vmp_tests COMMAND vmp_tests ${VMP_ROOT})
else()
  message(STATUS "tests/ boş ya da yok — vmp_tests atlandı (vmp_tool derlemesi etkilenmez)")
endif()

# ── kalkan (yalnız Windows hedefi) ───────────────────────────────────────────
if(WIN32)
  add_library(vmp_shield SHARED ${VMP_ROOT}/runtime/kalkan_v529c.c)
  target_link_libraries(vmp_shield PRIVATE user32 advapi32)
  add_executable(bd_test ${VMP_ROOT}/runtime/bd_test.c)
  add_executable(kalkan_inject ${VMP_ROOT}/runtime/kalkan_inject.c)
endif()

# ── kurulum ──────────────────────────────────────────────────────────────────
install(TARGETS vmp_tool RUNTIME DESTINATION bin)
