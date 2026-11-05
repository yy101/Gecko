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

#include "server_extension.h"
#define Base ((__int128_t)1 << 127)

// semi-honest
void UploadData(LibCass *cass, uint size, Lint **a, string sql, int thread_num, uint batch_size){
    cass->upload_index(a, size, sql, thread_num, batch_size);
}

// malicious
void UploadData(LibCass *cass, uint size, u256 **a, string sql, int thread_num, uint batch_size){
    cass->upload_index(a, size, sql, thread_num, batch_size);
}

// semi-honest
void benchmark_query(Fss fServer, LibCass *cass, NodeNetwork *nodeNet, uint size, uint batch_size, uint num_iterations, vector<string> sql, string vsql, int value_operation, Lint *b, Lint **Delta, ServerKeyLt** ltk, Lint * RetValue, uint8_t *key, uint32_t ecx, ThreadPool* pool, int thread_num) {   
    struct timeval startr, endr, startRSS, endRSS, startFSS, endFSS;
    unsigned long timerR, timerRSS, timerFSS;

    std::vector<std::future<void>> threadResults;

    int ring_size = nodeNet->RING;

    d_vec a;       // RSS shares of value vector
    d_vec_init(a, num_iterations, size);
    Lint *v = new Lint [2];
    uint bytes = (ring_size + 7) >> 3;
    uint8_t *buffer = new uint8_t[bytes];
    for (size_t j = 0; j < 2; j++) {
        nodeNet->prg_getrandom(j, bytes, 1, buffer);
        memcpy(v+j, buffer, bytes);
    }

    Lint ***fssres = new Lint **[num_iterations];
    Lint **value = new Lint *[2];
    Lint *c = new Lint [num_iterations*size];     // RSS shares of secure comparison function values
    __int128_t *rssres = new __int128_t [num_iterations*size];
    for(size_t k=0; k<num_iterations; k++){
        fssres[k] = new Lint *[2];
        //memset(rssres[k], 0, sizeof(__int128_t) * (size));

        for (size_t i = 0; i < 2; i++) {
            fssres[k][i] = new Lint[size];
            //memset(fssres[k][i], 0, sizeof(Lint) * (size));
        }
    }
    for (size_t i = 0; i < 2; i++) {
        value[i] = new Lint[size];
    }

    gettimeofday(&startr, NULL);   // start timer here
    if(!RSS_preload){
        CassPrepared ** SelectPrepared = cass->buildSelectStmt(sql, num_iterations);
        CassPrepared * SelectValuePrepared = cass->buildValueSelectStmt(vsql);
        for (int i = 0; i < thread_num; ++i) {
            threadResults.emplace_back(pool->enqueue(DBRetrival, cass, SelectPrepared, SelectValuePrepared, std::ref(a), value, i, num_iterations, thread_num));
        }
        // Wait for all tasks to complete
        for (auto &&result : threadResults) {
            result.get();
        }
        threadResults.clear();
    }
    gettimeofday(&endr, NULL);     // stop timer here
    timerR = 1e6 * (endr.tv_sec - startr.tv_sec) + endr.tv_usec - startr.tv_usec;

    gettimeofday(&startRSS, NULL); // start timer here
    Rss_Add(Delta, a, size, num_iterations);
    Rss_Mult(a, a, size*num_iterations, v);
    Rss_Reshare(a.d2, size * num_iterations, nodeNet);
    Rss_Mult_Vec(c, a, b, size, num_iterations, v);

    Rss_Open_Signal(rssres, c, num_iterations*size, ring_size, nodeNet);

    gettimeofday(&endRSS, NULL);   // stop timer here
    timerRSS = 1e6 * (endRSS.tv_sec - startRSS.tv_sec) + endRSS.tv_usec - startRSS.tv_usec;

    gettimeofday(&startFSS, NULL); // start timer here
    // Enqueue tasks
    for (int i = 0; i < thread_num; ++i) {
        threadResults.emplace_back(pool->enqueue(FSSWorker, std::ref(fServer), ltk, rssres, size, i, num_iterations, fssres, ecx, thread_num));
    }
    // Wait for all tasks to complete
    for (auto &&result : threadResults) {
        result.get();
    }
    gettimeofday(&endFSS, NULL); // stop timer here
    timerFSS = 1e6 * (endFSS.tv_sec - startFSS.tv_sec) + endFSS.tv_usec - startFSS.tv_usec;

    gettimeofday(&startRSS, NULL); // start timer here
    Rss_Reshare(fssres[0], size, nodeNet);
    for(uint k=1; k<num_iterations; k++){
        Rss_Reshare(fssres[k], size, nodeNet);
        Rss_Mult_Reshare(fssres[0], fssres[0], fssres[k], size, ring_size, nodeNet);
    }

    Lint* RetMult;
    //cout << value_operation << endl;
    Lint count = 0;
    switch (value_operation){  // 1: SUM; 2: COUNT; 3: AVERAGE; 4: VARIANCE; 5: VALUE;
        case 1:
            Rss_nMult(RetValue, fssres[0], value, size, malicious);
            break;
        case 2:
            for(uint i = 0; i < size; i++){
                RetValue[0] += fssres[0][0][i];
            }
            break;
        case 3:
            RetMult = new Lint[size*(1+malicious)];
            Rss_nMult(RetMult, fssres[0], value, size, malicious);
            for(uint i = 0; i < size; i++){
                count += fssres[0][0][i];
            }
            RetValue[0] = count;
            memcpy(RetValue+1, RetMult, size*sizeof(Lint));          
            delete RetMult;
            break;
        // case 4:
        //     RetMult = new Lint[size*(1+malicious)];
        //     Rss_nMult(RetMult, fssres[0], value, size, batch_size, malicious, 1);
        //     for(uint i = 0; i < size; i++){
        //         count += fssres[0][0][i];
        //         if(malicious){
        //             count_MAC += fssres[0][0][i+size];
        //         }
        //     }
        //     RetValue[0] = count;
        //     memcpy(RetValue+1, RetMult, size*sizeof(Lint));
        //     if(malicious){
        //         RetValue[2*size+1] = count_MAC;
        //         memcpy(RetValue+2*size+2, RetMult+size, size*sizeof(Lint));
        //     }

        //     Rss_nMult(RetMult, fssres[0], value, size, batch_size, malicious, 2);
        //     for(uint i = 0; i < size; i++){
        //         count += fssres[0][0][i];
        //         if(malicious){
        //             count_MAC += fssres[0][0][i+size];
        //         }
        //     }
        //     memcpy(RetValue+1+size, RetMult, size*sizeof(Lint));
        //     if(malicious){
        //         memcpy(RetValue+3*size+2, RetMult+size, size*sizeof(Lint));
        //     }
        //     delete RetMult;
        //     break;
        case 5:
            Rss_nMult(RetValue, fssres[0], value, size, malicious);
            break;
    }
    gettimeofday(&endRSS, NULL); // stop timer here
    timerRSS += 1e6 * (endRSS.tv_sec - startRSS.tv_sec) + endRSS.tv_usec - startRSS.tv_usec;

    printf("Retrieval cost: %.6lf ms\n", (double)(timerR * 0.001));
    printf("RSS cost: %.6lf ms\n", (double)(timerRSS * 0.001));
    printf("FSS cost: %.6lf ms\n", (double)(timerFSS * 0.001));

    for (uint k = 0; k < num_iterations; k++) {
        for (size_t i = 0; i < 2; i++) {
            delete[] fssres[k][i];
        }
        delete[] fssres[k];
    }
    delete[] c;
    delete[] rssres;
    delete[] fssres;
    delete[] v;
    delete[] buffer;
    d_vec_del(a);
}

// malicious
void benchmark_query(Fss fServer, LibCass *cass, NodeNetwork *nodeNet, uint size, uint batch_size, uint num_iterations, vector<string> sql, string vsql, int value_operation, u256 *b, u256 **Delta, u256 **Deltar, ServerKeyLt** ltk, __m128i* key_prg_ver, Lint * RetValue, uint8_t *key, uint32_t ecx, ThreadPool* pool, int thread_num, std::vector<uint8_t> HashKey, std::vector<uint8_t> &Hash_mac, u256 &w, u256 &wver) {   
    struct timeval startr, endr, startRSS, endRSS, startFSS, endFSS;
    unsigned long timerR, timerRSS, timerFSS;

    std::vector<std::future<void>> threadResults;

    int ring_size = nodeNet->RING;

    d_vec_256 a;       // RSS shares of value vector
    d_vec_256 aVer;    // RSS shares of β*value vector
    d_vec_init(a, num_iterations, size);
    d_vec_init(aVer, num_iterations, size);

    uint bytes = (256 + 7) >> 3;
    uint8_t *buffer = new uint8_t[bytes];
    u256 *v = new u256 [2];
    for (size_t j = 0; j < 2; j++) {
        memset(v+j, 0, sizeof(u256));
        nodeNet->prg_getrandom(j, bytes, 1, buffer);
        memcpy(v+j, buffer, bytes);
    }

    Lint ***fssres = new Lint **[num_iterations];
    Lint **value = new Lint *[2];
    value[0] = new Lint[size];
    value[1] = new Lint[size];
    u256 *c = new u256 [num_iterations*size];     // RSS shares of secure comparison function values
    u256 *cver = new u256 [num_iterations*size];  // RSS shares of β*secure comparison function values
    __int128_t *rssres = new __int128_t [num_iterations*size];
    
    for(size_t k=0; k<num_iterations; k++){
        fssres[k] = new Lint *[2];
        fssres[k][0] = new Lint[size*2];
        fssres[k][1] = new Lint[size*2];
        //memset(fssres[k][i], 0, sizeof(Lint) * (size*2));
    }

    gettimeofday(&startr, NULL);   // start timer here
    if(!RSS_preload){
        CassPrepared ** SelectPrepared = cass->buildSelectStmt(sql, num_iterations);
        CassPrepared * SelectValuePrepared = cass->buildValueSelectStmt(vsql);
        for (int i = 0; i < thread_num; ++i) {
            threadResults.emplace_back(pool->enqueue(DBRetrival_m, cass, SelectPrepared, SelectValuePrepared, std::ref(a), std::ref(aVer), value, i, num_iterations, thread_num));
        }
        // Wait for all tasks to complete
        for (auto &&result : threadResults) {
            result.get();
        }
        threadResults.clear();
    }
    gettimeofday(&endr, NULL);     // stop timer here
    timerR = 1e6 * (endr.tv_sec - startr.tv_sec) + endr.tv_usec - startr.tv_usec;

    gettimeofday(&startRSS, NULL); // start timer here
    Rss_Add(Delta, a, size, num_iterations);
    Rss_Mult(a, a, size*num_iterations, v);
    Rss_Mult(aVer, a, size*num_iterations, v);

    Rss_Reshare(a.d2, size * num_iterations, nodeNet);
    Rss_Reshare(aVer.d2, size * num_iterations, nodeNet);

    Rss_Mult_Vec(c, a, b, size, num_iterations, v);
    Rss_Mult_Vec(cver, aVer, b, size, num_iterations, v);
    #pragma omp parallel for
    for(uint i=0; i<size*num_iterations; i++){
        add_u256(w, c[i], w);
        add_u256(wver, cver[i], wver);
    }

    Rss_Open_Signal(rssres, c, num_iterations*size, ring_size, nodeNet);

    auto msg_bytes = serialize_int128_matrix(rssres, num_iterations*size);
    Hash_mac = hmac_sha256(HashKey, msg_bytes);

    gettimeofday(&endRSS, NULL);   // stop timer here
    timerRSS = 1e6 * (endRSS.tv_sec - startRSS.tv_sec) + endRSS.tv_usec - startRSS.tv_usec;

    gettimeofday(&startFSS, NULL); // start timer here
    // Enqueue tasks
    for (int i = 0; i < thread_num; ++i) {
        threadResults.emplace_back(pool->enqueue(FSSWorker, std::ref(fServer), ltk, rssres, size, i, num_iterations, fssres, ecx, thread_num));
    }
    // Wait for all tasks to complete
    for (auto &&result : threadResults) {
        result.get();
    }
    gettimeofday(&endFSS, NULL); // stop timer here
    timerFSS = 1e6 * (endFSS.tv_sec - startFSS.tv_sec) + endFSS.tv_usec - startFSS.tv_usec;

    gettimeofday(&startRSS, NULL); // start timer here
    Rss_Reshare(fssres[0], size*2, nodeNet);
    for(uint k=1; k<num_iterations; k++){
        Rss_Reshare(fssres[k], size*2, nodeNet);
        Rss_Mult_Reshare(fssres[0], fssres[0], fssres[k], size*2, ring_size, nodeNet);
    }

    Lint* RetMult;
    //cout << value_operation << endl;
    Lint count = 0;
    Lint count_MAC = 0;
    switch (value_operation){  // 1: SUM; 2: COUNT; 3: AVERAGE; 4: VARIANCE; 5: VALUE;
        case 1:
            Rss_nMult(RetValue, fssres[0], value, size, malicious);
            break;
        case 2:
            for(uint i = 0; i < size; i++){
                RetValue[0] += fssres[0][0][i];
                RetValue[1] += fssres[0][0][i+size];
            }
            break;
        case 3:
            RetMult = new Lint[size*(1+malicious)];
            Rss_nMult(RetMult, fssres[0], value, size, malicious);
            for(uint i = 0; i < size; i++){
                count += fssres[0][0][i];
                count_MAC += fssres[0][0][i+size];
            }
            RetValue[0] = count;
            memcpy(RetValue+1, RetMult, size*sizeof(Lint));
            RetValue[size+1] = count_MAC;
            memcpy(RetValue+size+2, RetMult+size, size*sizeof(Lint));          
            delete RetMult;
            break;
        // case 4:
        //     RetMult = new Lint[size*(1+malicious)];
        //     Rss_nMult(RetMult, fssres[0], value, size, batch_size, malicious, 1);
        //     for(uint i = 0; i < size; i++){
        //         count += fssres[0][0][i];
        //         if(malicious){
        //             count_MAC += fssres[0][0][i+size];
        //         }
        //     }
        //     RetValue[0] = count;
        //     memcpy(RetValue+1, RetMult, size*sizeof(Lint));
        //     if(malicious){
        //         RetValue[2*size+1] = count_MAC;
        //         memcpy(RetValue+2*size+2, RetMult+size, size*sizeof(Lint));
        //     }

        //     Rss_nMult(RetMult, fssres[0], value, size, batch_size, malicious, 2);
        //     for(uint i = 0; i < size; i++){
        //         count += fssres[0][0][i];
        //         if(malicious){
        //             count_MAC += fssres[0][0][i+size];
        //         }
        //     }
        //     memcpy(RetValue+1+size, RetMult, size*sizeof(Lint));
        //     if(malicious){
        //         memcpy(RetValue+3*size+2, RetMult+size, size*sizeof(Lint));
        //     }
        //     delete RetMult;
        //     break;
        case 5:
            Rss_nMult(RetValue, fssres[0], value, size, malicious);
            break;
    }
    gettimeofday(&endRSS, NULL); // stop timer here
    timerRSS += 1e6 * (endRSS.tv_sec - startRSS.tv_sec) + endRSS.tv_usec - startRSS.tv_usec;

    printf("Retrieval cost: %.3lf ms\n RSS cost: %.3lf ms\n FSS cost: %.3lf ms\n", (double)(timerR * 0.001), (double)(timerRSS * 0.001), (double)(timerFSS * 0.001));

    for (uint k = 0; k < num_iterations; k++) {
        for (size_t i = 0; i < 2; i++) {
            delete[] fssres[k][i];
        }
        delete[] fssres[k];
    }
    delete[] c;
    delete[] cver;
    delete[] rssres;
    delete[] fssres;
    delete[] v;
    delete[] buffer;
    d_vec_del(a);
    d_vec_del(aVer);
}

// semi-honest
void d_vec_init(d_vec &a, uint num_iterations, uint size){
    a.d0 = new Lint[2*num_iterations*size];
    a.d1 = new Lint[2*num_iterations*size];
    a.d2 = new Lint[2*num_iterations*size];
}

// semi-honest
void d_vec_del(d_vec &a){
    delete[] a.d0;
    delete[] a.d1;
    delete[] a.d2;
}

// malicious
void d_vec_init(d_vec_256 &a, uint num_iterations, uint size){
    a.d0 = new u256[2*num_iterations*size];
    a.d1 = new u256[2*num_iterations*size];
    a.d2 = new u256[2*num_iterations*size];
}

// malicious
void d_vec_del(d_vec_256 &a){
    delete[] a.d0;
    delete[] a.d1;
    delete[] a.d2;
}

// semi-honest
void DBRetrival(LibCass *cass, CassPrepared **SelectPrepared, CassPrepared * SelectValuePrepared, d_vec &a, Lint **value, int ThreadId, uint num_iterations, int thread_num){   
    for(uint k=0; k<num_iterations; k++){
        cass->Load_Index(SelectPrepared[k], thread_num, ThreadId, a, k, num_iterations, sizes);
    }
    cass->Load_Index(SelectValuePrepared, thread_num, ThreadId, value);
}

// malicious
void DBRetrival_m(LibCass *cass, CassPrepared **SelectPrepared, CassPrepared * SelectValuePrepared, d_vec_256 &a, d_vec_256 &aVer, Lint **value, int ThreadId, uint num_iterations, int thread_num){   
    for(uint k=0; k<num_iterations; k++){
        cass->Load_Index(SelectPrepared[k], thread_num, ThreadId, a, aVer, k, num_iterations, sizes);
    }
    cass->Load_Index_m(SelectValuePrepared, thread_num, ThreadId, value);
}

void FSSWorker(Fss &fServer, ServerKeyLt** ltk, __int128_t *res, uint size, int ThreadId, uint num_iterations, Lint*** fssres, uint32_t ecx, int thread_num){
    uint64_t lt_ans0, lt_ans1;
    Lint result;
    uint begin = ThreadId*size/thread_num;
    uint end = (ThreadId+1)*size/thread_num;
    uint i,k;
    uint offset=0;
    if(libfss_optimized){
        if(malicious){
            for(k=0; k<num_iterations; k++){
                const ServerKeyLt& lt_k0 = ltk[k][0];
                const ServerKeyLt& lt_k1 = ltk[k][1];
                const ServerKeyLt& lt_k0_ver = ltk[k][2];
                const ServerKeyLt& lt_k1_ver = ltk[k][3];

                __int128_t* __restrict res_ptr = res + offset;
                Lint* __restrict out0 = fssres[k][0];
                Lint* __restrict out1 = out0 + size;
                for(i = begin; i < end; i ++){
                    //std::cout << "res[i]=" << res[i] << std::endl;
                    result = res_ptr[i]+Base;
                    lt_ans0 = evaluateLt(&fServer, &lt_k0, result, ecx);
                    lt_ans1 = evaluateLt(&fServer, &lt_k1, result, ecx);
                    out0[i] = lt_ans0-lt_ans1;
                    
                    lt_ans0 = evaluateLt(&fServer, &lt_k0_ver, result, ecx);
                    lt_ans1 = evaluateLt(&fServer, &lt_k1_ver, result, ecx);
                    out1[i] = lt_ans0-lt_ans1;
                }
                offset += size;
            }
        } else{
            for(k=0; k<num_iterations; k++){
                const ServerKeyLt& lt_k0 = ltk[k][0];
                const ServerKeyLt& lt_k1 = ltk[k][1];
                __int128_t* __restrict res_ptr = res + offset;
                Lint* __restrict out0 = fssres[k][0];
                for(i = begin; i < end; i ++){
                    //std::cout << "res[i]=" << res[i] << std::endl;
                    result = res_ptr[i]+Base;
                    lt_ans0 = evaluateLt(&fServer, &lt_k0, result, ecx);
                    lt_ans1 = evaluateLt(&fServer, &lt_k1, result, ecx);
                    out0[i] = lt_ans0-lt_ans1;
                }
                offset += size;
            }
        }
    } else {
        if(malicious){
            for(k=0; k<num_iterations; k++){
                ServerKeyLt lt_k0 = ltk[k][0];
                ServerKeyLt lt_k1 = ltk[k][1];
                ServerKeyLt lt_k0_ver = ltk[k][2];
                ServerKeyLt lt_k1_ver = ltk[k][3];
                __int128_t* __restrict res_ptr = res + offset;
                Lint* __restrict out0 = fssres[k][0];
                Lint* __restrict out1 = out0 + size;
                for(i = begin; i < end; i ++){
                    //std::cout << "res[i]=" << res[i] << std::endl;
                    result = res_ptr[i]+Base;
                    lt_ans0 = evaluateLt_libfss(&fServer, &lt_k0, result);
                    lt_ans1 = evaluateLt_libfss(&fServer, &lt_k1, result);
                    out0[i] = lt_ans0-lt_ans1;

                    lt_ans0 = evaluateLt_libfss(&fServer, &lt_k0_ver, result);
                    lt_ans1 = evaluateLt_libfss(&fServer, &lt_k1_ver, result);
                    out1[i] = lt_ans0-lt_ans1;
                }
                offset += size;
            }
        } else {
            for(k=0; k<num_iterations; k++){
                ServerKeyLt lt_k0 = ltk[k][0];
                ServerKeyLt lt_k1 = ltk[k][1];
                __int128_t* __restrict res_ptr = res + offset;
                Lint* __restrict out0 = fssres[k][0];
                for(i = begin; i < end; i ++){
                    //std::cout << "res[i]=" << res[i] << std::endl;
                    result = res_ptr[i]+Base;
                    lt_ans0 = evaluateLt_libfss(&fServer, &lt_k0, result);
                    lt_ans1 = evaluateLt_libfss(&fServer, &lt_k1, result);
                    out0[i] = lt_ans0-lt_ans1;
                }
                offset += size;
            }
        }
    }
}