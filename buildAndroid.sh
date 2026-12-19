#!/bin/bash
export START_DIR="$(pwd)"
DIR_PWD=`pwd`
PRODUCT_NAME=androidmmbeltunnel
PRODUCT_NAME=${PRODUCT_NAME:-mmbeltunnel}
PRODUCT_VERSION=${PRODUCT_VERSION:-1.0}
PRODUCT_DEBARCH=$(dpkg --print-architecture)
bee2evpinstall=/opt/${PRODUCT_NAME}/bee2evp
bee2evp=/opt/${PRODUCT_NAME}/
build_root=$bee2evp/
#build_root=$bee2evp
openssl=$bee2evp/openssl
build_bee2evp=$build_root/build_bee2evp
build_bee2=$build_root/build_bee2
build_openssl=$build_root/build_openssl
local=$build_root
#local=$build_root
openssl_branch=OpenSSL_1_1_1w
openssl_patch=OpenSSL_1_1_1i.patch


install_prereq(){
  sudo apt-get update
    sudo apt-get install git gcc cmake python3 libconfig-dev
  git clone https://github.com/bcrypto/bee2evp.git $bee2evpinstall
  git clone https://github.com/agievich/bee2.git $bee2evpinstall/bee2
}

clean(){
  rm -rf $build_root/*
}

update_repos(){
  git submodule update --init
  git clone -b $openssl_branch --depth 1 https://github.com/openssl/openssl $openssl
  cd $openssl
  git apply $bee2evpinstall/btls/patch/$openssl_patch
  cp $bee2evpinstall/btls/btls.c ./ssl/
  cp $bee2evpinstall/btls/btls.h ./ssl/
}
 
build_bee2(){
  mkdir -p $build_bee2 && cd $build_bee2
  cmake -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_PIC=ON \
        -DCMAKE_INSTALL_PREFIX=/opt/androidmmbeltunnel/ \
        -DCMAKE_C_COMPILER=aarch64-linux-android21-clang \
        -DCMAKE_CXX_COMPILER=aarch64-linux-android21-clang++ \
        /opt/androidmmbeltunnel/bee2evp/bee2/
  make -j$(nproc) && ctest && make install
  ls -la $local/lib/libbee2_static.a
}


build_openssl(){
  mkdir -p $build_openssl && cd $build_openssl
  PATH=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH \
  CC=aarch64-linux-android21-clang \
  CXX=aarch64-linux-android21-clang++ \
  AR=aarch64-linux-android-ar \
  RANLIB=aarch64-linux-android-ranlib \
  $openssl/Configure android-arm64 -D__ANDROID_API__=21 --prefix=$local --openssldir=$local
  make -j$(nproc) all
  make install > build.log 2>&1 || (cat build.log && exit 1)
  ls -la $local/lib/libcrypto.a
  ls -la $local/lib/libssl.a
}


build_bee2evp(){
  mkdir -p $build_bee2evp && cd $build_bee2evp
  cmake -DCMAKE_BUILD_TYPE=Release \
        -DBEE2_LIBRARY_DIRS=/opt/androidmmbeltunnel/lib \
        -DBEE2_INCLUDE_DIRS=/opt/androidmmbeltunnel/include \
        -DOPENSSL_LIBRARY_DIRS=/opt/androidmmbeltunnel/lib \
        -DOPENSSL_INCLUDE_DIRS=/opt/androidmmbeltunnel/include \
        -DLIB_INSTALL_DIR=/opt/androidmmbeltunnel/lib \
        -DCMAKE_C_COMPILER=aarch64-linux-android21-clang \
        -DCMAKE_CXX_COMPILER=aarch64-linux-android21-clang++ \
        -DCMAKE_INSTALL_PREFIX=/opt/androidmmbeltunnel/ \
        /opt/androidmmbeltunnel/bee2evp/
  make -j$(nproc) && make install
  ls -la $local/lib/libbee2evp.so
}


attach_bee2evp(){
  cp $DIR_PWD/openssl.cnf $local/openssl.cnf
  sed -i -r "s|^dynamic_path = .*$|dynamic_path = ${local}/lib/libbee2evp.so|g" ${local}/openssl.cnf
}

test_bee2evp(){
  export LD_LIBRARY_PATH="$local/lib:${LD_LIBRARY_PATH:-}"
  cd $local/bin
  ./openssl version
  ./openssl engine -c -t bee2evp
}

tunnel_build(){
  export OPENSSL_CONF=/opt/${PRODUCT_NAME}/openssl.cnf
  rm -rf $build_bee2evp
  rm -rf $build_openssl
  rm -rf $build_bee2
  rm -rf $bee2evpinstall
  rm -rf $openssl
  cd $DIR_PWD
  touch $local/server_client.log
  
  cp ./config.ini  /opt/${PRODUCT_NAME}/share/
  cp -r ./keys/ /opt/${PRODUCT_NAME}/
  chmod +x ./build00.sh
  ./build00.sh
}


clean
install_prereq
update_repos
build_bee2
build_openssl
build_bee2evp
attach_bee2evp
