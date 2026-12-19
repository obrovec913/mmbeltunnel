# Set the initial directories and variables
$START_DIR = Get-Location
$PRODUCT_NAME = "mmbeltunnel74"
$PRODUCT_VERSION = "1.0"
$bee2evpinstall = "C:\opt\$PRODUCT_NAME\bee2evp"
$bee2evp = "C:\opt\$PRODUCT_NAME"
$build_root = "$bee2evp\"
$openssl = "$bee2evp\openssl"
$build_bee2evp = "$build_root\build_bee2evp"
$build_bee2 = "$build_root\build_bee2"
$build_openssl = "$build_root\build_openssl"
$local = "$build_root"
$openssl_branch = "OpenSSL_1_1_1w"
$openssl_patch = "OpenSSL_1_1_1i.patch"

function Install-Prerequisites {
    Write-Output "Cloning repositories..."
    git clone https://github.com/bcrypto/bee2evp.git $bee2evpinstall
    git clone https://github.com/agievich/bee2.git "$bee2evpinstall\bee2"
}

function Clean {
    Write-Output "Cleaning build directories..."
    Remove-Item -Recurse -Force "$build_root\*"
}

function Update-Repos {
    Write-Output "Updating repositories..."
    Set-Location $bee2evp
    git submodule update --init
    git clone -b $openssl_branch --depth 1 https://github.com/openssl/openssl $openssl
    Set-Location $openssl
    git apply "$bee2evpinstall\btls\patch\$openssl_patch"
    Copy-Item "$bee2evpinstall\btls\btls.c" ".\ssl\"
    Copy-Item "$bee2evpinstall\btls\btls.h" ".\ssl\"
}

function Build-Bee2 {
    Write-Output "Building Bee2..."
    New-Item -ItemType Directory -Path $build_bee2
    New-Item -ItemType Directory -Path $local
    Set-Location $build_bee2
    cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_PIC=ON -DCMAKE_INSTALL_PREFIX=$local "$bee2evpinstall\bee2\"    
    make -j
    ctest
    make install
    Get-ChildItem "$local\lib\libbee2_static.a"
}

function Build-OpenSSL {
    Write-Output "Building OpenSSL..."
    New-Item -ItemType Directory -Path $build_openssl
    New-Item -ItemType Directory -Path $local
    Set-Location $build_openssl
    & $openssl\config shared -d --prefix=$local --openssldir=$local
    make -j all
    make install *> build.log 2>&1
    Get-ChildItem "$local\lib\libcrypto.a"
    Get-ChildItem "$local\lib\libssl.a"
}

function Build-Bee2evp {
    Write-Output "Building Bee2EVP..."
    New-Item -ItemType Directory -Path $build_bee2evp
    Set-Location $build_bee2evp
    cmake -DCMAKE_BUILD_TYPE=Release `
        -DBEE2_LIBRARY_DIRS=$local\lib -DBEE2_INCLUDE_DIRS=$local\include `
        -DOPENSSL_LIBRARY_DIRS=$local\lib -DOPENSSL_INCLUDE_DIRS=$local\include `
        -DLIB_INSTALL_DIR=$local\lib -DCMAKE_INSTALL_PREFIX=$local $bee2evpinstall
    make -j
    make install
    Get-ChildItem "$local\lib\libbee2evp.so"
}

function Attach-Bee2evp {
    Write-Output "Attaching Bee2EVP to OpenSSL..."
    Copy-Item "$START_DIR\openssl.cnf" "$local\openssl.cnf"
    (Get-Content "$local\openssl.cnf") -replace "dynamic_path = .*", "dynamic_path = $local\lib\libbee2evp.so" | Set-Content "$local\openssl.cnf"
}

function Test-Bee2evp {
    Write-Output "Testing Bee2EVP..."
    $env:LD_LIBRARY_PATH = "$local\lib;" + $env:LD_LIBRARY_PATH
    Set-Location "$local\bin"
    & .\openssl version
    & .\openssl engine -c -t bee2evp
}

function Tunnel-Build {
    Write-Output "Building tunnel..."
    $env:OPENSSL_CONF = "C:\opt\$PRODUCT_NAME\openssl.cnf"
    
    Set-Location $START_DIR
    New-Item -ItemType File -Path "$local\server_client.log" -Force
    Copy-Item ".\config.ini" "C:\opt\$PRODUCT_NAME\bin\"
    Copy-Item -Recurse ".\keys\" "C:\opt\$PRODUCT_NAME\bin\"
    & .\build00.sh
}

# Run all functions
Clean
Install-Prerequisites
Update-Repos

