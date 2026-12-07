cmake_minimum_required(VERSION 3.16)
# optional extra components
if(EXISTS ${CMAKE_CURRENT_LIST_DIR}/components)
  set(EXTRA_COMPONENT_DIRS ${CMAKE_CURRENT_LIST_DIR}/components)
endif()
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(espghost_plus)
