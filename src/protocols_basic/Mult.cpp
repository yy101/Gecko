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

#include "Mult.h"

//  For party 1, a[0,1]=a_2,3; b[0,1]=b_2,3;  c[0,1] = c_2,3;
//  For party 2, a[0,1]=a_3,1; b[0,1]=b_3,1;  c[0,1] = c_3,1;
//  For party 3, a[0,1]=a_1,2; b[0,1]=b_1,2;  c[0,1] = c_1,2;
void Rss_Mult_Bitwise(Lint **c, Lint **a, Lint **b, uint size, uint ring_size, NodeNetwork *nodeNet) {
    // uint bytes = (nodeNet->RING[ring_size] + 7) >> 3;
    uint bytes = (ring_size + 7) >> 3;
    uint i;

    Lint *v = new Lint[size];

    uint8_t *buffer = new uint8_t[bytes * size];
    nodeNet->prg_getrandom(1, bytes, size, buffer);

    for (i = 0; i < size; i++) {
        // nodeNet->prg_getrandom(1, bytes, c[0]+i);
        memcpy(c[0] + i, buffer + i * bytes, bytes);

        v[i] = ((a[0][i] & b[0][i]) ^ (a[0][i] & b[1][i]) ^ (a[1][i] & b[0][i])) ^ c[0][i];
    }
    // communication
    nodeNet->SendAndGetDataFromPeer(v, c[1], size);
    nodeNet->prg_getrandom(0, bytes, size, buffer);

    for (i = 0; i < size; i++) {
        c[1][i] = c[1][i] ^ c[0][i];
        // nodeNet->prg_getrandom(0, bytes, c[0]+i);
        memcpy(c[0] + i, buffer + i * bytes, bytes);
        c[0][i] = c[0][i] ^ v[i];
    }

    // free
    delete[] v;
    delete[] buffer;
}

//  For party 1, a[0,1]=a_2,3; b[0,1]=b_2,3;  c[0,1] = c_2,3;
//  For party 2, a[0,1]=a_3,1; b[0,1]=b_3,1;  c[0,1] = c_3,1;
//  For party 3, a[0,1]=a_1,2; b[0,1]=b_1,2;  c[0,1] = c_1,2;
void Rss_Mult(Lint **c, Lint **a, Lint **b, uint size, uint ring_size, NodeNetwork *nodeNet) {
    // uint bytes = (nodeNet->RING[ring_size] + 7) >> 3;
    uint bytes = (ring_size + 7) >> 3;
    uint i;

    Lint *v = new Lint[size];

    uint8_t *buffer = new uint8_t[bytes * size];
    nodeNet->prg_getrandom(1, bytes, size, buffer);
    // memcpy(c[0], buffer, size*bytes);

    for (i = 0; i < size; i++) {
        memcpy(c[0] + i, buffer + i * bytes, bytes);
        v[i] = a[0][i] * b[0][i] + a[0][i] * b[1][i] + a[1][i] * b[0][i] - c[0][i];
    }
    // communication
    // nodeNet->SendAndGetDataFromPeer(v, c[1], size);

    //  struct timeval start;
    // struct timeval end;
    // unsigned long timer;

    // gettimeofday(&start, NULL); //start timer here
    nodeNet->SendAndGetDataFromPeer(v, c[1], size);
    // gettimeofday(&end, NULL); //stop timer here
    // timer = 1000000 * (end.tv_sec - start.tv_sec) + end.tv_usec - start.tv_usec;
    // printf("Runtime for Mult send with data size %d = %.6lf ms\n", size, (double)(timer * 0.001));

    nodeNet->prg_getrandom(0, bytes, size, buffer);

    for (i = 0; i < size; i++) {
        c[1][i] = c[1][i] + c[0][i];
        // nodeNet->prg_getrandom(0, bytes, c[0]+i);
        memcpy(c[0] + i, buffer + i * bytes, bytes);
        c[0][i] = c[0][i] + v[i];
        //std::cout << "c[0][i]=" << c[0][i] << std::endl;
        //std::cout << "c[1][i]=" << c[1][i] << std::endl;
    }

    // free
    delete[] v;
    delete[] buffer;
}

void Rss_nMult(Lint *c, Lint **a, Lint **b, uint size, bool malicious){
    if(malicious){
        #pragma omp parallel for
        for (uint i = 0; i < size; i++) {
            c[i] = a[1][i] * b[1][i] - a[0][i] * b[0][i];
            c[i+size] = a[1][i+size] * b[1][i] - a[0][i+size] * b[0][i];
        }
    } else {
        #pragma omp parallel for
        for (uint i = 0; i < size; i++) {
            c[i] = a[1][i] * b[1][i] - a[0][i] * b[0][i];
        }
    }
}

void Rss_Reshare(Lint **a, uint size, NodeNetwork *nodeNet){
    nodeNet->SendAndGetDataFromPeer(a[0], a[1], size);
    uint i;
    #pragma omp parallel for
    for(i=0; i < size; i++){
        a[1][i] += a[0][i];
    }
    // for (i=0; i < size; i += 2) {
    //     __m256i vec1 = _mm256_loadu_si256((__m256i*)&a[1][i]);
    //     __m256i vec0 = _mm256_loadu_si256((__m256i*)&a[0][i]);
    //     vec1 = _mm256_add_epi64(vec1, vec0);
    //     _mm256_storeu_si256((__m256i*)&a[1][i], vec1);
    // }
}

void Rss_Mult_Reshare(Lint **c, Lint **a, Lint **b, uint size, uint ring_size, NodeNetwork *nodeNet) {
    uint i;
    uint bytes = (ring_size + 7) >> 3;
    Lint *v = new Lint[size];
    Lint *random = new Lint[size];
    uint8_t *buffer = new uint8_t[bytes * size];
    nodeNet->prg_getrandom(1, bytes, size, buffer);
    memcpy(random, buffer, bytes * size);
    
    #pragma omp parallel for
    for (i = 0; i < size; i++) {
        v[i] = a[1][i] * b[1][i] - a[0][i] * b[0][i] - random[i];
    }
    nodeNet->SendAndGetDataFromPeer(v, c[1], size);
    nodeNet->prg_getrandom(0, bytes, size, buffer);

    #pragma omp parallel for
    for (i = 0; i < size; i++) {
        c[1][i] += random[i];
        // nodeNet->prg_getrandom(0, bytes, c[0]+i);
        memcpy(random + i, buffer + i * bytes, bytes);
        c[0][i] = random[i]+v[i];
        c[1][i] += c[0][i];
    }

    delete[] v;
    delete[] random;
    delete[] buffer;
}

void Rss_Add(Lint **Delta, d_vec &a, uint size, uint num_iterations) {
    uint i,k;

    uint offset0 = 0;
    uint offset1 = size*num_iterations;
    for(k=0; k<num_iterations; k++){
        Lint temp0 = Delta[k][0];
        Lint temp1 = Delta[k][1];
        #pragma omp parallel for
        for (i = 0; i < size; i++) {
            a.d1[offset0+i] += temp0;
            a.d1[offset1+i] += temp1;
        }
        offset0 += size;
        offset1 += size;
    }
}

// 256-bit ring
void Rss_Add(u256 **Delta, d_vec_256 &a, uint size, uint num_iterations) {
    uint i,k;

    uint offset0 = 0;
    uint offset1 = size*num_iterations;
    for(k=0; k<num_iterations; k++){
        u256 temp0 = Delta[k][0];
        u256 temp1 = Delta[k][1];
        #pragma omp parallel for
        for (i = 0; i < size; i++) {
            add_u256(a.d1[offset0+i], temp0, a.d1[offset0+i]);
            add_u256(a.d1[offset1+i], temp1, a.d1[offset1+i]);
        }
        offset0 += size;
        offset1 += size;
    }
}

void Rss_Mult(d_vec &a, const d_vec &b, uint size, Lint* v){
    uint i;
    Lint temp = v[1] - v[0];

    uint offset1 = size;
    #pragma omp parallel for
    for (i = 0; i < size; i++) {
        a.d2[i] = a.d1[offset1+i]*b.d1[offset1+i] - a.d1[i]*b.d1[i] + temp;
    }
}

// 256-bit ring
void Rss_Mult(d_vec_256 &a, const d_vec_256 &b, uint size, u256* v){
    uint i;

    u256 temp;
    sub_u256(v[1], v[0], temp);
    uint offset1 = size;
    #pragma omp parallel for
    for (i = 0; i < size; i++) {
        u256 t1, t2;
        mul_u256(a.d1[offset1+i], b.d1[offset1+i], t1);
        mul_u256(a.d1[i], b.d1[i], t2);

        // inline sub + add 
        __uint128_t low = t1.v[0] - t2.v[0];
        __uint128_t borrow = (low > t1.v[0]);

        __uint128_t high = t1.v[1] - t2.v[1] - borrow;

        // add temp
        __uint128_t low2 = low + temp.v[0];
        __uint128_t carry = (low2 < low);

        __uint128_t high2 = high + temp.v[1] + carry;

        a.d2[i].v[0] = low2;
        a.d2[i].v[1] = high2;
    }
}

void Rss_Reshare(Lint *data, uint size, NodeNetwork *nodeNet){
    nodeNet->SendAndGetDataFromPeer(data, data+size, size);
    #pragma omp parallel for
    for (uint i = 0; i < size; i++) {
        data[i+size] += data[i];
    }
}

// 256-bit ring
void Rss_Reshare(u256 *data, uint size, NodeNetwork *nodeNet){
    nodeNet->SendAndGetDataFromPeer(data, data+size, size);
    #pragma omp parallel for
    for (uint i = 0; i < size; i++) {
        add_u256(data[i+size], data[i], data[i+size]);
    }
}

void Rss_Mult_Vec(Lint *c, const d_vec &a, Lint* b, uint size, uint num_iterations, Lint* v) {
    uint i,k;
    Lint temp = v[1] - v[0];

    uint offset0 = 0;
    uint offset1 = size*num_iterations;
    uint offsetb0 = 0;
    uint offsetb1 = 3*num_iterations;
    for(k=0; k<num_iterations; k++){
        const Lint b0 = b[offsetb0];
        const Lint b1 = b[offsetb0+1];
        const Lint b2 = b[offsetb0+2];
        const Lint b3 = b[offsetb1];
        const Lint b4 = b[offsetb1+1];
        const Lint b5 = b[offsetb1+2];

        #pragma omp parallel for
        for (i = 0; i < size; i++) {
            c[offset0+i] = a.d0[offset1+i] * b3 - a.d0[offset0+i] * b0\
                    + a.d1[offset1+i] * b4 - a.d1[offset0+i] * b1\
                    + a.d2[offset1+i] * b5 - a.d2[offset0+i] * b2 + temp;
        }
        offset0 += size;
        offset1 += size;
        offsetb0 += 3;
        offsetb1 += 3;
    }
}

// 256-bit ring
void Rss_Mult_Vec(u256 *c, const d_vec_256 &a, u256* b, uint size, uint num_iterations, u256* v) {
    uint i,k;
    u256 temp;
    sub_u256(v[1], v[0], temp);

    uint offset0 = 0;
    uint offset1 = size*num_iterations;
    uint offsetb0 = 0;
    uint offsetb1 = 3*num_iterations;

    for(k=0; k<num_iterations; k++){
        const u256 b0 = b[offsetb0];
        const u256 b1 = b[offsetb0+1];
        const u256 b2 = b[offsetb0+2];
        const u256 b3 = b[offsetb1];
        const u256 b4 = b[offsetb1+1];
        const u256 b5 = b[offsetb1+2];

        #pragma omp parallel for
        for (i = 0; i < size; i++) {
            u256 sum, buf;
            mul_u256(a.d0[offset1+i], b3, sum);
            mul_u256(a.d0[offset0+i], b0, buf);
            sub_u256(sum, buf, sum);
            mul_u256(a.d1[offset1+i], b4, buf);
            add_u256(sum, buf, sum);
            mul_u256(a.d1[offset0+i], b1, buf);
            sub_u256(sum, buf, sum);
            mul_u256(a.d2[offset1+i], b5, buf);
            add_u256(sum, buf, sum);
            mul_u256(a.d2[offset0+i], b2, buf);
            sub_u256(sum, buf, sum);
            add_u256(sum, temp, c[offset0+i]);
        }
        offset0 += size;
        offset1 += size;
        offsetb0 += 3;
        offsetb1 += 3;
    }
}

void Rss_Mult_Random(Lint **c, uint size, uint batch_size, uint ring_size, NodeNetwork *nodeNet) {
    uint bytes = (ring_size + 7) >> 3;
    Lint *v = new Lint[batch_size];
    memset(v, 0, batch_size*sizeof(unsigned long));
    Lint *v1 = new Lint[batch_size];
    memset(v1, 0, batch_size*sizeof(unsigned long));
    
    uint8_t *buffer = new uint8_t[bytes * batch_size];
    nodeNet->prg_getrandom(1, bytes, batch_size, buffer);
    memcpy(v, buffer, batch_size*bytes);
    nodeNet->prg_getrandom(0, bytes, batch_size, buffer);
    memcpy(v1, buffer, batch_size*bytes);
    
    uint i,j;
    int index;
    for (i = 0; i < size; i++) {
        index = i*batch_size;
        for(j = 0; j < batch_size; j++){
            c[0][index+j] = c[0][index+j]-v[j]+v1[j];
        }
    }

    delete[] v;
    delete[] v1;
    delete[] buffer;
}

//  For party 1, a[0,1]=a_2,3; b[0,1]=b_2,3;  c[0,1] = c_2,3;
//  For party 2, a[0,1]=a_3,1; b[0,1]=b_3,1;  c[0,1] = c_3,1;
//  For party 3, a[0,1]=a_1,2; b[0,1]=b_1,2;  c[0,1] = c_1,2;
void Rss_MultPub(Lint *c, Lint **a, Lint **b, uint size, uint ring_size, NodeNetwork *nodeNet) {
    uint i; // used for loops

    // uint bytes = (nodeNet->RING[ring_size] +7) >> 3;
    uint bytes = (ring_size + 7) >> 3;

    Lint **sendbuf = new Lint *[3];
    Lint **recvbuf = new Lint *[3];
    for (i = 0; i < 3; i++) {
        sendbuf[i] = new Lint[size];
        memset(sendbuf[i], 0, sizeof(Lint) * size);
        recvbuf[i] = new Lint[size];
        memset(recvbuf[i], 0, sizeof(Lint) * size);
    }

    int pid = nodeNet->getID();
    Lint *v = new Lint[size];
    Lint *v_a = new Lint[size];

    Lint opa = 0;
    Lint opb = 0;
    switch (pid) {
    case 1:
        opa = 1;
        opb = 1;
        break;
    case 2:
        opa = -1;
        opb = 1;
        break;
    case 3:
        opa = -1;
        opb = -1;
        break;
    }

    uint8_t *buffer = new uint8_t[bytes * size];
    nodeNet->prg_getrandom(0, bytes, size, buffer);
    for (i = 0; i < size; i++) {
        memcpy(v_a + i, buffer + i * bytes, bytes);
    }
    nodeNet->prg_getrandom(1, bytes, size, buffer);
    for (i = 0; i < size; i++) {
        memcpy(c + i, buffer + i * bytes, bytes);
    }

    for (i = 0; i < size; i++) {
        v[i] = a[0][i] * b[0][i] + a[0][i] * b[1][i] + a[1][i] * b[0][i];
        c[i] = v[i] + opb * c[i] + opa * v_a[i];
    }

    // communication
    // move data into buf
    for (i = 1; i <= 3; i++) {
        if (i == (uint)pid)
            continue;
        memcpy(sendbuf[i - 1], c, sizeof(Lint) * size);
    }

    nodeNet->multicastToPeers(sendbuf, recvbuf, size, ring_size);

    memcpy(v_a, recvbuf[nodeNet->map_3pc[0] - 1], sizeof(Lint) * size);
    memcpy(v, recvbuf[nodeNet->map_3pc[1] - 1], sizeof(Lint) * size);

    for (i = 0; i < size; i++) {
        // mask here
        c[i] = c[i] + v_a[i] + v[i];
        c[i] = c[i] & nodeNet->SHIFT[ring_size];
    }

    // free
    delete[] v;
    delete[] v_a;
    delete[] buffer;
    for (i = 0; i < 3; i++) {
        delete[] sendbuf[i];
        delete[] recvbuf[i];
    }
    delete[] sendbuf;
    delete[] recvbuf;
}
