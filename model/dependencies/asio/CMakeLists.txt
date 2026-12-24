include(FetchContent)

FetchContent_Declare(
  asio
  URL https://github.com/chriskohlhoff/asio/archive/refs/tags/asio-1-40-0.tar.gz
  URL_HASH SHA3_256=1465bed3113bfaf28091554a64e4d99bcb646d536a1fd2374c497901eecffed6
)

# Allow downloads to be turned off (in particular, for targets that don't need it).
option(DOWNLOAD_ASIO "Download asio" ON)

if (DOWNLOAD_ASIO)
  if(VOS_MODEL_OFFLINE AND NOT IS_DIRECTORY "${FETCHCONTENT_SOURCE_DIR_ASIO}")
    message(FATAL_ERROR "Offline Asio input is missing; run model dependencies first")
  endif()
  FetchContent_MakeAvailable(asio)

  add_library(asio INTERFACE
      "${asio_SOURCE_DIR}/include/asio.hpp"
  )
  target_include_directories(asio INTERFACE
      "${asio_SOURCE_DIR}/include"
  )
  target_compile_definitions(asio INTERFACE
      -DASIO_NO_DEPRECATED
  )

  # On Rocky Linux 8.9, the build fails unless linked with -pthread.
  set(THREADS_PREFER_PTHREAD_FLAG TRUE)
  find_package(Threads)
  target_link_libraries(asio INTERFACE Threads::Threads)
endif()
