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

#ifndef _SERVER_EXTENSION
#define _SERVER_EXTENSION
#include <sys/time.h>
#include <fstream>
#include <iostream>
#include <stdio.h>
#include <string>
#include <vector>
#include <omp.h>
#include "shuffle.h"
#include "fss-common.h"
#include "fss-server.h"
#include "fss-client.h"
#include "3pc_all.h"
#include "mpc_util.h"
#include "aes_ni.h"
#include "ThreadPool.h"

using namespace std;

void d_vec_init(d_vec &a, uint num_iterations, uint size);
void d_vec_del(d_vec &a);
void d_vec_init(d_vec_256 &a, uint num_iterations, uint size);
void d_vec_del(d_vec_256 &a);
void UploadData(LibCass *cass, uint size, Lint **a, string sql, int thread_num, uint batch_size);
void UploadData(LibCass *cass, uint size, u256 **a, string sql, int thread_num, uint batch_size);
void benchmark_query(Fss fServer, LibCass *cass, NodeNetwork *nodeNet, uint size, uint batch_size, uint num_iterations, vector<string> sql, string vsql, int value_operation, Lint *b, Lint **Delta, ServerKeyLt** ltk, Lint * RetValue, uint8_t *key, uint32_t ecx, ThreadPool* pool, int thread_num);
void benchmark_query(Fss fServer, LibCass *cass, NodeNetwork *nodeNet, uint size, uint batch_size, uint num_iterations, vector<string> sql, string vsql, int value_operation, u256 *b, u256 **Delta, u256 **Deltar, ServerKeyLt** ltk, __m128i* key_prg_ver, Lint * RetValue, uint8_t *key, uint32_t ecx, ThreadPool* pool, int thread_num, std::vector<uint8_t> HashKey, std::vector<uint8_t> &Hash_mac, u256 &w, u256 &wver);
void DBRetrival(LibCass *cass, CassPrepared **SelectPrepared, CassPrepared * SelectValuePrepared, d_vec &a, Lint **value, int ThreadId, uint num_iterations, int thread_num);
void DBRetrival_m(LibCass *cass, CassPrepared **SelectPrepared, CassPrepared * SelectValuePrepared, d_vec_256 &a, d_vec_256 &aVer, Lint **value, int ThreadId, uint num_iterations, int thread_num);
void FSSWorker(Fss &fServer, ServerKeyLt** ltk, __int128_t *res, uint size, int ThreadId, uint num_iterations, Lint*** fssres, uint32_t ecx, int thread_num);

extern bool libfss_optimized;
extern bool malicious;
extern bool RSS_preload;
extern uint sizes;

#endif
