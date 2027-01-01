include(FetchContent)

# Allow downloads to be turned off (in particular, for targets that don't need it).
option(DOWNLOAD_CLI11 "Download CLI11" ON)

FetchContent_Declare(cli11
  # PR 1472: reject negative unsigned payloads after binary/octal prefixes.
  URL "https://codeload.github.com/CLIUtils/CLI11/tar.gz/21141b5ec4c3b57555b84dbd7cd982f6053f5d45"
  URL_HASH SHA256=058dff1ba234d26c902281d4b5123116be8f542d2a76880e5fa73e14567523cd
)

if(DOWNLOAD_CLI11)
  if(VOS_MODEL_OFFLINE AND NOT IS_DIRECTORY "${FETCHCONTENT_SOURCE_DIR_CLI11}")
    message(FATAL_ERROR "Offline CLI11 input is missing; run model dependencies first")
  endif()
  FetchContent_MakeAvailable(cli11)
endif()
