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

#include "Cass.h"

    //connect Cassandra
    bool LibCass::connect(int pid, string IP, string dc)
    {
        if (m_bConnect) return true;

        m_pCluster = cass_cluster_new();
        m_pSession = cass_session_new();
        cass_cluster_set_contact_points(m_pCluster, IP.c_str());
        cass_cluster_set_protocol_version(m_pCluster, CASS_PROTOCOL_VERSION_V4);
        cass_cluster_set_port(m_pCluster, 9042);
        m_pConnFuture = cass_session_connect(m_pSession, m_pCluster);
        if (cass_future_error_code(m_pConnFuture)!=CASS_OK) 
        {
            const char* message;
            size_t message_length;
            cass_future_error_message(m_pConnFuture, &message, &message_length);
            fprintf(stderr, "Unable to connect: '%.*s'\n", (int)message_length, message);
            return false;
        }
        printf("Cassandra Connect Success!\n");
        m_bConnect = true;

        string CQL = "CREATE KEYSPACE IF NOT EXISTS Keyspace"+to_string(pid)+" WITH REPLICATION = {'class': 'NetworkTopologyStrategy','"+ dc +"':1};";
        // printf("%s\n", CQL.c_str());
        CassStatement* DBStatement = cass_statement_new(CQL.c_str(), 0);
        CassFuture* result_future = cass_session_execute(m_pSession, DBStatement);

        cass_statement_free(DBStatement);
        cass_future_free(result_future);
        return m_bConnect;
    }

    //disconnect Cassandra
    void LibCass::disconnect()
    {
        if (!m_bConnect) return;

        CassFuture *pCloseFuture = cass_session_close(m_pSession);
        cass_future_wait(pCloseFuture);
        cass_future_free(pCloseFuture);

        if (m_pInsertStmt) cass_prepared_free(m_pInsertStmt);
        if(m_pSelectStmt_size){
            for(int i=0; i<m_pSelectStmt_size; i++){
                cass_prepared_free(m_pSelectStmt[i]);
            }
            free(m_pSelectStmt);
        }
        if (m_pValueSelectStmt) cass_prepared_free(m_pValueSelectStmt);
        cass_future_free(m_pConnFuture);
        cass_cluster_free(m_pCluster);
        cass_session_free(m_pSession);
        m_bConnect = false;
        printf("Disonnect Successful!\n");
    }

    CassPrepared * LibCass::buildInsertStmt(string query){
        if(m_pInsertStmt){
            cass_prepared_free(m_pInsertStmt);
        }
        CassFuture *pPrepareFuture = cass_session_prepare(m_pSession, query.c_str());
        m_pInsertStmt = (CassPrepared*)cass_future_get_prepared(pPrepareFuture);
        cass_future_free(pPrepareFuture);
        return m_pInsertStmt;
    }

    CassPrepared ** LibCass::buildSelectStmt(vector<string> query, int num_iterations){
        if(m_pSelectStmt_size){
            #pragma omp parallel for
            for(int i=0; i<m_pSelectStmt_size; i++){
                cass_prepared_free(m_pSelectStmt[i]);
            }
            delete[] m_pSelectStmt;
        }
        m_pSelectStmt = new CassPrepared* [num_iterations];
        m_pSelectStmt_size = num_iterations;
        #pragma omp parallel for
        for(int i=0; i<m_pSelectStmt_size; i++){
            CassFuture *pPrepareFuture = cass_session_prepare(m_pSession, query[i].c_str());
            m_pSelectStmt[i] = (CassPrepared*)cass_future_get_prepared(pPrepareFuture);
            cass_future_free(pPrepareFuture);
        }
        return m_pSelectStmt;
    }

    CassPrepared * LibCass::buildValueSelectStmt(string query){
        if(m_pValueSelectStmt){
            cass_prepared_free(m_pValueSelectStmt);
        }
        CassFuture *pPrepareFuture = cass_session_prepare(m_pSession, query.c_str());
        m_pValueSelectStmt = (CassPrepared*)cass_future_get_prepared(pPrepareFuture);
        cass_future_free(pPrepareFuture);
        return m_pValueSelectStmt;
    }

    bool LibCass::create_table(string CQL){
        CassStatement* KeyspaceStatement = cass_statement_new(CQL.c_str(), 0);
        CassFuture* result_future = cass_session_execute(m_pSession, KeyspaceStatement);
        cass_statement_free(KeyspaceStatement);
        cass_future_free(result_future);
        return true;
    }

    // semi-honest
    bool LibCass::upload_index(Lint** data, int size, string InsertQuery, int ThreadNum, uint batch_size){
        CassPrepared *InsertPrepared = buildInsertStmt(InsertQuery.c_str());
        if (!InsertPrepared) {
            std::cerr << "Prepared statement build failed!" << std::endl;
            return false;
        }
        CassBatch *batch = cass_batch_new(CASS_BATCH_TYPE_LOGGED); 
        cass_batch_set_consistency(batch, CASS_CONSISTENCY_QUORUM);
        //int id = ThreadId*size/ThreadNum;
        //for(; id<(ThreadId+1)*size/ThreadNum; id++){
        unsigned char temp[128];
        uint j, offset;
        cout << size << endl;
        for(int id = 0; id<size; id++){
            CassStatement* InsertStatement = cass_prepared_bind(InsertPrepared);
            cass_statement_bind_int8(InsertStatement, 0, id%ThreadNum);
            cass_statement_bind_int32(InsertStatement, 1, id);
            offset = 0;
            for(j=0; j<batch_size; j++){
                memcpy(temp+offset, data[0]+id*batch_size+j, 16);
                offset += 16;
                memcpy(temp+offset, data[1]+id*batch_size+j, 16);
                offset += 16;
            }
            cass_statement_bind_bytes(InsertStatement, 2, (cass_byte_t*)temp, offset);
            cass_batch_add_statement(batch, InsertStatement);
            cass_statement_free(InsertStatement);
            if(id % 16384 == 16383){
                // cout << count << " : " << iid << " : " << idot << endl;
                CassFuture *batchFuture = cass_session_execute_batch(m_pSession, batch);
                if (cass_future_error_code(batchFuture) != CASS_OK) {
                    const char* msg;
                    size_t msg_len;
                    cass_future_error_message(batchFuture, &msg, &msg_len);
                    std::cerr << "Batch Error: " << std::string(msg, msg_len) << std::endl;
                }
                cass_future_free(batchFuture);
                cass_batch_free(batch);
                batch = cass_batch_new(CASS_BATCH_TYPE_LOGGED);
                cass_batch_set_consistency(batch, CASS_CONSISTENCY_QUORUM);
                usleep(100000);
            }
        }
        CassFuture *batchFuture = cass_session_execute_batch(m_pSession, batch);
        cass_future_free(batchFuture);
        cass_batch_free(batch);
        return true;
    }

    // malicious
    bool LibCass::upload_index(u256** data, int size, string InsertQuery, int ThreadNum, uint batch_size){
        CassPrepared *InsertPrepared = buildInsertStmt(InsertQuery.c_str());
        if (!InsertPrepared) {
            std::cerr << "Prepared statement build failed!" << std::endl;
            return false;
        }
        CassBatch *batch = cass_batch_new(CASS_BATCH_TYPE_LOGGED); 
        cass_batch_set_consistency(batch, CASS_CONSISTENCY_QUORUM);
        //int id = ThreadId*size/ThreadNum;
        //for(; id<(ThreadId+1)*size/ThreadNum; id++){
        unsigned char temp[512];
        uint j, offset;
        cout << size << endl;
        for(int id = 0; id<size; id++){
            CassStatement* InsertStatement = cass_prepared_bind(InsertPrepared);
            cass_statement_bind_int8(InsertStatement, 0, id%ThreadNum);
            cass_statement_bind_int32(InsertStatement, 1, id);
            offset = 0;
            for(j=0; j<batch_size; j++){
                memcpy(temp+offset, data[0]+id*batch_size+j, sizeof(u256));
                offset += sizeof(u256);
                memcpy(temp+offset, data[1]+id*batch_size+j, sizeof(u256));
                offset += sizeof(u256);
            }
            cass_statement_bind_bytes(InsertStatement, 2, (cass_byte_t*)temp, offset);
            cass_batch_add_statement(batch, InsertStatement);
            cass_statement_free(InsertStatement);
            if(id % 16384 == 16383){
                // cout << count << " : " << iid << " : " << idot << endl;
                CassFuture *batchFuture = cass_session_execute_batch(m_pSession, batch);
                if (cass_future_error_code(batchFuture) != CASS_OK) {
                    const char* msg;
                    size_t msg_len;
                    cass_future_error_message(batchFuture, &msg, &msg_len);
                    std::cerr << "Batch Error: " << std::string(msg, msg_len) << std::endl;
                }
                cass_future_free(batchFuture);
                cass_batch_free(batch);
                batch = cass_batch_new(CASS_BATCH_TYPE_LOGGED);
                cass_batch_set_consistency(batch, CASS_CONSISTENCY_QUORUM);
                usleep(100000);
            }
        }
        CassFuture *batchFuture = cass_session_execute_batch(m_pSession, batch);
        cass_future_free(batchFuture);
        cass_batch_free(batch);
        return true;
    }

    // semi-honest
    int LibCass::Load_Index(CassPrepared *SelectPrepared, int ThreadNum, int ThreadId, d_vec &data, uint k, uint num_iterations, uint size){
        CassStatement* SelectStatement = cass_prepared_bind(SelectPrepared);
        cass_statement_set_consistency(SelectStatement, CASS_CONSISTENCY_QUORUM);
        cass_statement_bind_int8(SelectStatement, 0, ThreadId);
        //cass_statement_set_paging_size(SelectStatement, 64);
            
        CassFuture* result_future = cass_session_execute(m_pSession, SelectStatement);
        const CassResult* result = cass_future_get_result(result_future);
        CassIterator* rows = cass_iterator_from_result(result);

        int count = 0;
        int index = ThreadId;   //(count*ThreadNum+ThreadId)*batch_size;
        char column_name[] = "data";
        const cass_byte_t* bytes;
        size_t bytes_size;
        Lint* d0_lo = data.d0 + k*size;
        Lint* d0_hi = data.d0 + k*size+num_iterations*size;
        Lint* d1_lo = data.d1 + k*size;
        Lint* d1_hi = data.d1 + k*size+num_iterations*size;

        while(cass_iterator_next(rows)) {
            const CassRow* row = cass_iterator_get_row(rows);
            const CassValue* value = cass_row_get_column_by_name(row, column_name);
            cass_value_get_bytes(value, &bytes, &bytes_size);
            Lint src[4];
            memcpy(src, bytes, sizeof(Lint)*4);

            d0_lo[index] = src[0];
            d0_hi[index] = src[1];
            d1_lo[index] = src[2];
            d1_hi[index] = src[3];
            count++;
            index += ThreadNum;
        }
        
        cass_statement_free(SelectStatement);

        cass_result_free(result);
        cass_future_free(result_future);
        cass_iterator_free(rows);

        return count;
    }

    // malicious
    int LibCass::Load_Index(CassPrepared *SelectPrepared, int ThreadNum, int ThreadId, d_vec_256 &data, d_vec_256 &dataVer, uint k, uint num_iterations, uint size){
        CassStatement* SelectStatement = cass_prepared_bind(SelectPrepared);
        cass_statement_set_consistency(SelectStatement, CASS_CONSISTENCY_QUORUM);
        cass_statement_bind_int8(SelectStatement, 0, ThreadId);
        //cass_statement_set_paging_size(SelectStatement, 64);
            
        CassFuture* result_future = cass_session_execute(m_pSession, SelectStatement);
        const CassResult* result = cass_future_get_result(result_future);
        CassIterator* rows = cass_iterator_from_result(result);

        int count = 0;
        int index = ThreadId;   //(count*ThreadNum+ThreadId)*batch_size;
        char column_name[] = "data";
        int offset;
        const cass_byte_t* bytes;
        size_t bytes_size;

        uint data_offset0 = k*size;
        uint data_offset1 = data_offset0+num_iterations*size;

        while(cass_iterator_next(rows)) {
            const CassRow* row = cass_iterator_get_row(rows);
            const CassValue* value = cass_row_get_column_by_name(row, column_name);
            cass_value_get_bytes(value, &bytes, &bytes_size);
            offset = 0;
            memcpy(data.d0+data_offset0+index, bytes+offset, sizeof(u256));
            offset += sizeof(u256);
            memcpy(data.d0+data_offset1+index, bytes+offset, sizeof(u256));
            offset += sizeof(u256);
            memcpy(data.d1+data_offset0+index, bytes+offset, sizeof(u256));
            offset += sizeof(u256);
            memcpy(data.d1+data_offset1+index, bytes+offset, sizeof(u256));
            offset += sizeof(u256);
            
            memcpy(dataVer.d0+data_offset0+index, bytes+offset, sizeof(u256));
            offset += sizeof(u256);
            memcpy(dataVer.d0+data_offset1+index, bytes+offset, sizeof(u256));
            offset += sizeof(u256);
            memcpy(dataVer.d1+data_offset0+index, bytes+offset, sizeof(u256));
            offset += sizeof(u256);
            memcpy(dataVer.d1+data_offset1+index, bytes+offset, sizeof(u256));
            offset += sizeof(u256);
            count++;
            index += ThreadNum;
        }
        
        cass_statement_free(SelectStatement);

        cass_result_free(result);
        cass_future_free(result_future);
        cass_iterator_free(rows);

        return count;
    }

    // semi-honest
    int LibCass::Load_Index(CassPrepared *SelectPrepared, int ThreadNum, int ThreadId, Lint** data){
        CassStatement* SelectStatement = cass_prepared_bind(SelectPrepared);
        cass_statement_set_consistency(SelectStatement, CASS_CONSISTENCY_QUORUM);
        cass_statement_bind_int8(SelectStatement, 0, ThreadId);
        //cass_statement_set_paging_size(SelectStatement, 64);
            
        CassFuture* result_future = cass_session_execute(m_pSession, SelectStatement);
        //获取查询结果
        const CassResult* result = cass_future_get_result(result_future);
        CassIterator* rows = cass_iterator_from_result(result);

        int count = 0;
        int index = ThreadId;   //(count*ThreadNum+ThreadId)*batch_size;
        char column_name[] = "data";
        int offset;
        const cass_byte_t* bytes;
        size_t bytes_size;
        while(cass_iterator_next(rows)) {
            const CassRow* row = cass_iterator_get_row(rows);
            const CassValue* value = cass_row_get_column_by_name(row, column_name);
            cass_value_get_bytes(value, &bytes, &bytes_size);
            offset = 32;   // sizeof(Lint)*2
            memcpy(data[0]+index, bytes+offset, 16);
            offset += 16;
            memcpy(data[1]+index, bytes+offset, 16);

            count++;
            index += ThreadNum;
        }
        cass_statement_free(SelectStatement);

        cass_result_free(result);
        cass_future_free(result_future);
        cass_iterator_free(rows);

        return count;
    }

    // malicious
    int LibCass::Load_Index_m(CassPrepared *SelectPrepared, int ThreadNum, int ThreadId, Lint** data){
        CassStatement* SelectStatement = cass_prepared_bind(SelectPrepared);
        cass_statement_set_consistency(SelectStatement, CASS_CONSISTENCY_QUORUM);
        cass_statement_bind_int8(SelectStatement, 0, ThreadId);
        //cass_statement_set_paging_size(SelectStatement, 64);
            
        CassFuture* result_future = cass_session_execute(m_pSession, SelectStatement);
        //获取查询结果
        const CassResult* result = cass_future_get_result(result_future);
        CassIterator* rows = cass_iterator_from_result(result);

        int count = 0;
        int index = ThreadId;   //(count*ThreadNum+ThreadId)*batch_size;
        char column_name[] = "data";
        int offset;
        const cass_byte_t* bytes;
        size_t bytes_size;
        while(cass_iterator_next(rows)) {
            const CassRow* row = cass_iterator_get_row(rows);
            const CassValue* value = cass_row_get_column_by_name(row, column_name);
            cass_value_get_bytes(value, &bytes, &bytes_size);
            offset = 64;   // sizeof(u256)*2
            memcpy(data[0]+index, bytes+offset, 16);   // low 16-bit
            offset += 32;
            memcpy(data[1]+index, bytes+offset, 16);

            count++;
            index += ThreadNum;
        }
        cass_statement_free(SelectStatement);

        cass_result_free(result);
        cass_future_free(result_future);
        cass_iterator_free(rows);

        return count;
    }