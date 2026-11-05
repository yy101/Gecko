/*   
   Gecko: Lightweight Private Range Search for Distributed Databases


   This program is free software: you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation, either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#include "mpc_util.h"

void print_binary(Lint n, uint size){
    uint temp = size-1;
    int i = size-1;
    uint b;
    while(i !=-1) {
        b = GET_BIT(n, temp);
        printf("%u", b);
        temp--;
        i -= 1;
    }
    printf("\n");
}

void print_u256(const u256& x) {
    // 转成 cpp_int 最简单可靠
    cpp_int high = (cpp_int)x.v[1];
    cpp_int low  = (cpp_int)x.v[0];

    cpp_int value = (high << 128) + low;

    std::cout << value << std::endl;
}

void print128(__int128_t x) {
    if (x < 0) {
        putchar('-');
        x = -x;
    }
    if (x > 9) print128(x / 10);
    putchar(x % 10 + '0');
}

void convert128ToFloat(const Lint* input, int len, float*& output) {
    for (int i = 0; i < len; i++) {
        std::memcpy(&output[i], &input[i], sizeof(float));
    }
}

// Function to convert string to __uint128_t
__uint128_t stringToUint128(const std::string& str) {
    __uint128_t result = 0;
    for (char c : str) {
        result = result * 10 + (c - '0');
    }
    return result;
}

// Function to convert __uint128_t to string
std::string uint128ToString(__uint128_t value) {
    std::string result;
    while (value > 0) {
        result = char('0' + value % 10) + result;
        value /= 10;
    }
    return result.empty() ? "0" : result;
}

__int128_t range(int batch, uint64_t gamma_rand, uint64_t delta_r, uint64_t zeta_r){
    if(batch == 2){
        return gamma_rand;
    } else if(batch == 1){
        return -2*(__int128_t)gamma_rand*delta_r;
    } else{
        return (__int128_t)zeta_r;
    }
}

// 256-bit ring
u256 range256(int batch, uint64_t gamma_rand, uint64_t delta_r, uint64_t zeta_r){
    if(batch == 2){
        u256 r;
        r.v[0] = gamma_rand;
        r.v[1] = 0;
        return r;
    } else if(batch == 1){
        u256 r;
        r.v[0] = 2*(__int128_t)gamma_rand*delta_r;
        r.v[1] = 0;
        r.v[0] = ~r.v[0]+1;
        r.v[1] = ~r.v[1];
        return r;
    } else{
        u256 r;
        r.v[0] = zeta_r;
        r.v[1] = 0;
        return r;
    }
}

__int128_t ipow(__int128_t data, int exp, int precision, __int128_t offset){
    if(exp == 1){
        return 2*((data << precision) + offset);
    } else{
        return 1;
    }
}

// 256-bit ring
u256 ipow(__int128_t data, int exp, int precision, __int128_t offset, u256 beta){
    u256 ret;
    if(exp == 3){
        ret.v[0] = 2*((data << precision) + offset);
        ret.v[1] = 0;
        mul_u256(ret, beta, ret);
        return ret;
    } else if(exp == 2){
        return beta;
    } else if(exp == 1){
        ret.v[0] = 2*((data << precision) + offset);
        ret.v[1] = 0;
        return ret;
    } else{
        ret.v[0] = 1;
        ret.v[1] = 0;
        return ret;
    }
}

u256 parse_u256(const std::string& s) {
    cpp_int x(s);

    u256 r;
    r.v[0] = ( __uint128_t )(x & ((cpp_int(1) << 128) - 1));
    r.v[1] = ( __uint128_t )(x >> 128);

    return r;
}

/*double I2F(int value, int precision, int length){
    double ret = value >> precision;
    float decimal = (value << (length-precision-1)) >> (length-precision-1);
    ret += decimal / pow(2, precision);
    return ret;
}

__int128_t F2I(double value, int precision){
    __int128_t ret = value;
    ret = (ret << precision) + (value-ret) * pow(2, precision);
    return ret;
}*/

double absMax(double *input, uint size){
    double max = abs(input[0]);
    for (size_t i = 1; i < size; i++) {
        if (abs(input[i]) > max) {
            max = abs(input[i]);
        }
    }
    return max;
}

double absMax(std::vector<double> input){
    double max = abs(input[0]);
    for (size_t i = 1; i < input.size(); i++) {
        if (abs(input[i]) > max) {
            max = abs(input[i]);
        }
    }
    return max;
}


double getScale(uint bound, double *input, uint size){
    double abs_max = absMax(input, size);
    return ((double) bound / abs_max);
}

double getScale(uint bound, std::vector<double> x){

    double abs_max = absMax(x);
    return ((double) bound / abs_max);
}

void q_applyScale(sLint *output, double *input, double scale, uint size){
    for (size_t i = 0; i < size ; i++) {
        // y.at(i) = scale * x.at(i);
        output[i] = input[i] * scale;
    }
}

std::vector<uint8_t> hmac_sha256(
        const std::vector<uint8_t>& key,
        const std::vector<uint8_t>& msg) 
{
    unsigned char buf[EVP_MAX_MD_SIZE];
    unsigned int len = 0;

    HMAC(EVP_sha256(),
         key.data(), key.size(),
         msg.data(), msg.size(),
         buf, &len);

    return std::vector<uint8_t>(buf, buf + len);
}

void serialize_int128(__int128 x, uint8_t out[16]) {
    memcpy(out, &x, 16);
}

std::vector<uint8_t> serialize_int128_matrix(__int128* msg, int size) {
    std::vector<uint8_t> out;
    out.resize(size * sizeof(__int128));

    std::memcpy(out.data(), msg, size * sizeof(__int128));
    return out;
}