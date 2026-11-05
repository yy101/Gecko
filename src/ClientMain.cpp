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

#include "ClientMain.h"

uint gamma_rand;
uint delta_r;
uint zeta_r;
u256 beta_r;

int main(int argc, char **argv) {
    vector<string> IPs;
    vector<int> Ports;
    loadConfig(argv[1], IPs, Ports);

    std::ifstream configFile(argv[2]);
    if (!configFile.is_open()) {
        throw std::runtime_error("Could not open config file");
    }

    nlohmann::json jsonConfig;
    configFile >> jsonConfig;
    uint operation = jsonConfig.at("operation").get<uint>();
    uint num_ands = jsonConfig.at("num_ands").get<uint>();
    bool malicious = jsonConfig.at("malicious").get<bool>();
    uint size = pow(2, jsonConfig.at("data_size (2^x)").get<int>());
    bool floatNum = jsonConfig.at("float").get<bool>(); // 0: integer, 1: float
    bool libfss_optimized = jsonConfig.at("libfss_optimized").get<bool>(); // 0: libfss, 1: libfss optimized
    string filename = jsonConfig.at("source_path").get<string>();
    gamma_rand = jsonConfig.at("gamma").get<uint>();
    delta_r = jsonConfig.at("delta").get<uint>();
    zeta_r = jsonConfig.at("zeta").get<uint>();
    beta_r = parse_u256(jsonConfig.at("beta").get<std::string>());

    switch (operation)
    {
    case 1:
        cout << "operation: create table" << endl;
        break;

    case 2:
        cout << "operation: upload data" << endl;
        break;

    case 3:
        cout << "operation: range query" << endl;
        break;
    
    default:
        cout << "operation not recognized" << endl;
        return 0;
    }
    cout << "size = " << size << endl;
    cout << "num_ands = " << num_ands << endl;

    struct timeval start, end;
    unsigned long timer;
    gettimeofday(&start, NULL); // start timer here
    client_main(operation, size, malicious, num_ands, IPs, Ports, floatNum, filename, libfss_optimized);
    gettimeofday(&end, NULL); // stop timer here
    timer = 1e6 * (end.tv_sec - start.tv_sec) + end.tv_usec - start.tv_usec;
    printf("operation cost: %.3lf ms\n", (double)(timer * 0.001));
    return 0;
}

void client_main(int operation, uint size, bool malicious, uint num_iterations, vector<string> IPs, vector<int> Ports, bool floatNum, string filename, bool libfss_optimized) {
    __int128_t xl = 0;
    __int128_t xr = std::numeric_limits<int>::max();
    bool reverse = false;
    string AggOp = "";
    vector<string> cqls;
    vector<string> vcqls;
    vector<boost::unique_future<vector<int>>> threads;
    Lint** fssres = new Lint*[3];
    Lint** fssverres = new Lint*[3];
    char** hash_macs = new char*[3];
    
    if(operation == 1){
        // create table
        string sql = "SECCREATE TABLE transportation.taxi (id INT, TripSeconds INT, PRIMARY KEY(id))";
        CQLParser(sql, floatNum, cqls, vcqls, xl, xr, reverse, AggOp);
        for(int i=0; i<3; i++){
            string request = to_string(1)+"!"+cqls[i];
            cout << request << endl;
            int request_length = request.size();
            int bufferSize = request_length+sizeof(request_length);
            char* reqdata = new char[bufferSize];
            memcpy(reqdata, &request_length, sizeof(request_length));
            memcpy(reqdata+sizeof(request_length), request.c_str(), request_length);
            //sendRequest(IPs[i], Ports[i], request, reqdata, 0);
            threads.emplace_back(boost::async(boost::bind(&sendRequest, IPs[i], Ports[i], reqdata, bufferSize, num_iterations, fssres[i], fssverres[i], hash_macs[i], malicious)));
        }

        for(int count =0; count < 3; count++){
            auto& rthread = threads[count];
            boost::wait_for_any(rthread);
        }
    } else if(operation == 2){
        // insert data
        string sql = "SECINSERT INTO transportation.taxi (id, TripSeconds) VALUES (?, ?)";
        CQLParser(sql, floatNum, cqls, vcqls, xl, xr, reverse, AggOp);

        std::random_device rd;  
        std::mt19937 gen(rd());
        std::uniform_int_distribution<unsigned long> distrib(0, std::numeric_limits<unsigned long>::max());
        size_t seed = distrib(gen);
        
        if(malicious){
            u256 **Data1 = new u256 *[3];    // additive shares of data vector
            uint batch_size = 4;
            for (int i = 0; i < 3; i++) {
                Data1[i] = new u256[size * batch_size];
                memset(Data1[i], 0, sizeof(u256) * (size * batch_size));
            }
            readCSV(filename.c_str(), floatNum, Data1, size, batch_size, seed);

            u256 **a = new u256 *[2];        // RSS shares of data vector (sent to the data center)
            for (int i = 0; i < 2; i++) {
                a[i] = new u256[(size * batch_size)];
                memset(a[i], 0, sizeof(u256) * (size * batch_size));
            }

            for(int id=0; id<3; id++){
                memcpy(a[0], Data1[id], sizeof(u256) * (size * batch_size));
                for(uint i=0; i < size*batch_size; i++){
                    add_u256(Data1[(id+1)%3][i], Data1[id][i], a[1][i]);
                }

                string request = to_string(2)+"!"+to_string(size)+"!"+cqls[id]+"!";
                cout << request << endl;
                int request_length = request.size();
                int bufferSize = 2 * sizeof(u256) * (size * batch_size)+request_length+sizeof(request_length);
                char* reqdata = new char[bufferSize];
                memcpy(reqdata, &request_length, sizeof(request_length));
                size_t offset = sizeof(request_length);
                memcpy(reqdata+offset, request.c_str(), request_length);
                offset += request_length;
                memcpy(reqdata+offset, a[0], sizeof(u256) * (size * batch_size));
                offset += sizeof(u256) * (size * batch_size);
                memcpy(reqdata+offset, a[1], sizeof(u256) * (size * batch_size));

                //sendRequest(IPs[id], Ports[id], request, reqdata, bufferSize);
                threads.emplace_back(boost::async(boost::bind(&sendRequest, IPs[id], Ports[id], reqdata, bufferSize, num_iterations, fssres[id], fssverres[id], hash_macs[id], malicious)));
            }

            for(int count =0; count < 3; count++){
                auto& rthread = threads[count];
                boost::wait_for_any(rthread);
            }

            for (int i = 0; i < 3; i++) {
                delete[] Data1[i];
            }
            delete[] Data1;
            
            for (int i = 0; i < 2; i++) {
                delete[] a[i];
            }
            delete[] a;
        } else {
            uint batch_size = 2;
            Lint **Data1 = new Lint *[3];   // addtive shares of data vector
            for (int i = 0; i < 3; i++) {
                Data1[i] = new Lint[(size * batch_size)];
                memset(Data1[i], 0, sizeof(Lint) * (size * batch_size));
            }
            readCSV(filename.c_str(), floatNum, Data1, size, batch_size, seed);

            Lint **a = new Lint *[2];      // RSS shares of data vector (sent to the data center)
            for (int i = 0; i < 2; i++) {
                a[i] = new Lint[(size * batch_size)];
                memset(a[i], 0, sizeof(Lint) * (size * batch_size));
            }

            for(int id=0; id<3; id++){
                memcpy(a[0], Data1[id], sizeof(Lint) * (size * batch_size));
                for(uint i=0; i < size*batch_size; i++){
                    a[1][i] = Data1[(id+1)%3][i]+Data1[id][i];
                }

                string request = to_string(2)+"!"+to_string(size)+"!"+cqls[id]+"!";
                cout << request << endl;
                int request_length = request.size();
                int bufferSize = 2 * sizeof(Lint) * (size * batch_size)+request_length+sizeof(request_length);
                char* reqdata = new char[bufferSize];
                memcpy(reqdata, &request_length, sizeof(request_length));
                size_t offset = sizeof(request_length);
                memcpy(reqdata+offset, request.c_str(), request_length);
                offset += request_length;
                memcpy(reqdata+offset, a[0], sizeof(Lint) * (size * batch_size));
                offset += sizeof(Lint) * (size * batch_size);
                memcpy(reqdata+offset, a[1], sizeof(Lint) * (size * batch_size));

                //sendRequest(IPs[id], Ports[id], request, reqdata, bufferSize);
                threads.emplace_back(boost::async(boost::bind(&sendRequest, IPs[id], Ports[id], reqdata, bufferSize, num_iterations, fssres[id], fssverres[id], hash_macs[id], malicious)));
            }

            for(int count =0; count < 3; count++){
                auto& rthread = threads[count];
                boost::wait_for_any(rthread);
            }

            for (int i = 0; i < 3; i++) {
                delete[] Data1[i];
            }
            delete[] Data1;
            
            for (int i = 0; i < 2; i++) {
                delete[] a[i];
            }
            delete[] a;
        }
    } else if(operation == 3){
        omp_set_num_threads(16);

        uint32_t eax, ebx, ecx, edx;
        eax = ebx = ecx = edx = 0;
        __get_cpuid(1, &eax, &ebx, &ecx, &edx);

        struct timeval start_token, end_token;
        unsigned long timer_token;
        gettimeofday(&start_token, NULL); // start timer here
        // range query
        string sql = "SELECT TripSeconds FROM transportation.taxi SECWHERE 200 < TripSeconds < 400";
        //string sql = "SELECT SUM(TripSeconds) FROM transportation.taxi SECWHERE 200 < TripSeconds < 400";
        //string sql = "SELECT TripSeconds FROM transportation.taxi SECWHERE 200 > TripSeconds or TripSeconds > 400";
        CQLParser(sql, floatNum, cqls, vcqls, xl, xr, reverse, AggOp);

        Fss fClient;
        uint32_t numBits = 128;
        initializeClient(&fClient, numBits, 2, ecx);

        struct timeval start, end;
        unsigned long timer;
        uint64_t sigma = 0;

        if(malicious) {
            uint batch_size = 3;
            u256 *b = new u256 [2*num_iterations*batch_size];  // RSS shares of query vector (sent to the data center)
            u256 **Delta = new u256 *[num_iterations];         // RSS shares of Δ (sent to the data center)
            u256 **Deltar = new u256 *[num_iterations];        // RSS shares of Δ*β (sent to the data center)
            u256 **DataDelta = new u256 *[num_iterations];     // additive shares of Δ
            u256 **DataDeltar = new u256 *[num_iterations];    // additive shares of Δ*β
            u256 ***Data2 = new u256 **[num_iterations];       // additive shares of query vector
            ServerKeyLt** ltk = new ServerKeyLt*[num_iterations];
            for (uint k = 0; k < num_iterations; k++){
                Delta[k] = new u256 [2];
                Deltar[k] = new u256 [2];
                ltk[k] = new ServerKeyLt[4];
                Data2[k] = new u256 *[3];
                DataDelta[k] = new u256 [3];
                DataDeltar[k] = new u256 [3];
                for (int i = 0; i < 3; i++) {
                    Data2[k][i] = new u256[batch_size];
                    memset(Data2[k][i], 0, sizeof(u256) * batch_size);
                }
            }

            ServerKeyLt** lt_k0 = new ServerKeyLt*[num_iterations];
            ServerKeyLt** lt_k1 = new ServerKeyLt*[num_iterations];
            ServerKeyLt** lt_k0_ver = new ServerKeyLt*[num_iterations];
            ServerKeyLt** lt_k1_ver = new ServerKeyLt*[num_iterations];
            for(uint k=0; k<num_iterations; k++){
                lt_k0[k] = new ServerKeyLt[3];
                lt_k1[k] = new ServerKeyLt[3];
                lt_k0_ver[k] = new ServerKeyLt[3];
                lt_k1_ver[k] = new ServerKeyLt[3];
            }
            
            TokenGen(fClient, batch_size, num_iterations, xl, xr, Data2, DataDelta, DataDeltar, lt_k0, lt_k1, lt_k0_ver, lt_k1_ver, sigma, ecx, libfss_optimized);
            
            gettimeofday(&end_token, NULL); // stop timer here
            timer_token = 1e6 * (end_token.tv_sec - start_token.tv_sec) + end_token.tv_usec - start_token.tv_usec;
            printf("token generation cost: %.6lf ms\n", (double)(timer_token * 0.001));
            
            gettimeofday(&start, NULL); // start timer here

            unsigned char key[16];
            RAND_bytes(key, 16);
            for(int id=0; id<3; id++){
                for(uint k=0; k<num_iterations; k++){
                    memcpy(ltk[k], lt_k0[k]+id, sizeof(ServerKeyLt));
                    memcpy(ltk[k]+1, lt_k1[k]+(id+2)%3, sizeof(ServerKeyLt));
                    memcpy(ltk[k]+2, lt_k0_ver[k]+id, sizeof(ServerKeyLt));
                    memcpy(ltk[k]+3, lt_k1_ver[k]+(id+2)%3, sizeof(ServerKeyLt));

                    memcpy(Delta[k], DataDelta[k]+id, sizeof(u256));
                    add_u256(DataDelta[k][(id+1)%3], DataDelta[k][id], Delta[k][1]);
                    memcpy(Deltar[k], DataDeltar[k]+id, sizeof(u256));
                    add_u256(DataDeltar[k][(id+1)%3], DataDeltar[k][id], Deltar[k][1]);

                    memcpy(b+k*batch_size, Data2[k][id], sizeof(u256) * batch_size);
                    for(uint i=0; i < batch_size; i++){
                        add_u256(Data2[k][(id+1)%3][i], Data2[k][id][i], b[(k+num_iterations)*batch_size+i]);
                    }
                }

                char* Serial;
                size_t Serial_Size;
                serialize(fClient, Serial, Serial_Size);

                char* SerialKey;
                size_t SerialKey_Size;
                serializeKey((const ServerKeyLt**)ltk, num_iterations, 4, fClient.numBits, SerialKey, SerialKey_Size);

                string request = to_string(3)+"!"+to_string(num_iterations);
                for(uint k=0; k<num_iterations; k++){
                    request += "!"+cqls[id];
                }
                request += "!"+AggOp+"!"+vcqls[id]+"!";
                int request_length = request.size();
                //cout << request << endl;

                int bufferSize = sizeof(u256) * batch_size * 2 * num_iterations + sizeof(u256) * 4 * num_iterations + Serial_Size + SerialKey_Size + request_length + sizeof(request_length) + 16;
                char* reqdata = new char[bufferSize];
                memcpy(reqdata, &request_length, sizeof(request_length));
                memcpy(reqdata+sizeof(request_length), request.c_str(), request_length);
                size_t offset = request_length + sizeof(request_length);
                memcpy(reqdata+offset, Serial, Serial_Size);
                offset += Serial_Size;
                memcpy(reqdata+offset, SerialKey, SerialKey_Size);
                offset += SerialKey_Size;
                memcpy(reqdata+offset, b, sizeof(u256) * 2* batch_size * num_iterations);
                offset += sizeof(u256) * 2* batch_size * num_iterations;
                for(uint k=0; k<num_iterations; k++){
                    memcpy(reqdata+offset, Delta[k], sizeof(u256) * 2);
                    offset += sizeof(u256) * 2;
                    memcpy(reqdata+offset, Deltar[k], sizeof(u256) * 2);
                    offset += sizeof(u256) * 2;
                }
                memcpy(reqdata+offset, key, 16);

                threads.emplace_back(boost::async(boost::bind(&sendRequest, IPs[id], Ports[id], reqdata, bufferSize, num_iterations, std::ref(fssres[id]), std::ref(fssverres[id]), std::ref(hash_macs[id]), malicious)));
                
                delete[] Serial;
                delete[] SerialKey;
            }
            for (uint k = 0; k < num_iterations; k++) {
                for (int i = 0; i < 3; i++) {
                    delete[] Data2[k][i];
                }
                delete[] Delta[k];
                delete[] Deltar[k];
                delete[] DataDelta[k];
                delete[] DataDeltar[k];
                delete[] ltk[k];
                delete[] Data2[k];
                delete[] lt_k0[k];
                delete[] lt_k1[k];
                delete[] lt_k0_ver[k];
                delete[] lt_k1_ver[k];
            }
            delete[] Data2;
            delete[] lt_k0;
            delete[] lt_k1;
            delete[] lt_k0_ver;
            delete[] lt_k1_ver;
            delete[] b;
            delete[] Delta;
            delete[] Deltar;
            delete[] DataDelta;
            delete[] DataDeltar;
            delete[] ltk;
        } else {   // semi-honest
            uint batch_size = 3;
            Lint *b = new Lint [2*num_iterations*batch_size];  // RSS shares of query vector (sent to the data center)
            Lint **Delta = new Lint *[num_iterations];         // RSS shares of Δ (sent to the data center)
            Lint **DataDelta = new Lint *[num_iterations];     // additive shares of Δ
            Lint ***Data2 = new Lint **[num_iterations];       // additive shares of query vector
            ServerKeyLt** ltk = new ServerKeyLt*[num_iterations];
            for (uint k = 0; k < num_iterations; k++){
                Delta[k] = new Lint [2];
                ltk[k] = new ServerKeyLt[4];
                Data2[k] = new Lint *[3];
                DataDelta[k] = new Lint [3];
                for (int i = 0; i < 3; i++) {
                    Data2[k][i] = new Lint[batch_size];
                    memset(Data2[k][i], 0, sizeof(Lint) * batch_size);
                }
            }

            ServerKeyLt** lt_k0 = new ServerKeyLt*[num_iterations];
            ServerKeyLt** lt_k1 = new ServerKeyLt*[num_iterations];
            for(uint k=0; k<num_iterations; k++){
                lt_k0[k] = new ServerKeyLt[3];
                lt_k1[k] = new ServerKeyLt[3];
            }
            
            TokenGen(fClient, batch_size, num_iterations, xl, xr, Data2, DataDelta, lt_k0, lt_k1, sigma, ecx, libfss_optimized);
            
            gettimeofday(&end_token, NULL); // stop timer here
            timer_token = 1e6 * (end_token.tv_sec - start_token.tv_sec) + end_token.tv_usec - start_token.tv_usec;
            printf("token generation cost: %.3lf ms\n", (double)(timer_token * 0.001));
            
            gettimeofday(&start, NULL); // start timer here
            for(int id=0; id<3; id++){
                for(uint k=0; k<num_iterations; k++){
                    memcpy(ltk[k], lt_k0[k]+id, sizeof(ServerKeyLt));
                    memcpy(ltk[k]+1, lt_k1[k]+(id+2)%3, sizeof(ServerKeyLt));

                    Delta[k][0] = DataDelta[k][id];
                    Delta[k][1] = DataDelta[k][(id+1)%3]+DataDelta[k][id];

                    memcpy(b+k*batch_size, Data2[k][id], sizeof(Lint) * batch_size);
                    for(uint i=0; i < batch_size; i++){
                        b[(k+num_iterations)*batch_size+i] = Data2[k][(id+1)%3][i]+Data2[k][id][i];
                    }
                }

                char* Serial;
                size_t Serial_Size;
                serialize(fClient, Serial, Serial_Size);

                char* SerialKey;
                size_t SerialKey_Size;
                serializeKey((const ServerKeyLt**)ltk, num_iterations, 2, fClient.numBits, SerialKey, SerialKey_Size);

                string request = to_string(3)+"!"+to_string(num_iterations);
                for(uint k=0; k<num_iterations; k++){
                    request += "!"+cqls[id];
                }
                request += "!"+AggOp+"!"+vcqls[id]+"!";
                int request_length = request.size();
                //cout << request << endl;

                int bufferSize = sizeof(Lint) * batch_size * 2 * num_iterations + sizeof(Lint) * 2 * num_iterations + Serial_Size + SerialKey_Size + request_length + sizeof(request_length);
                char* reqdata = new char[bufferSize];
                memcpy(reqdata, &request_length, sizeof(request_length));
                memcpy(reqdata+sizeof(request_length), request.c_str(), request_length);
                size_t offset = request_length + sizeof(request_length);
                memcpy(reqdata+offset, Serial, Serial_Size);
                offset += Serial_Size;
                memcpy(reqdata+offset, SerialKey, SerialKey_Size);
                offset += SerialKey_Size;
                memcpy(reqdata+offset, b, sizeof(Lint) * 2* batch_size * num_iterations);
                offset += sizeof(Lint) * 2* batch_size * num_iterations;
                for(uint k=0; k<num_iterations; k++){
                    memcpy(reqdata+offset, Delta[k], sizeof(Lint) * 2);
                    offset += sizeof(Lint) * 2;
                }

                threads.emplace_back(boost::async(boost::bind(&sendRequest, IPs[id], Ports[id], reqdata, bufferSize, num_iterations, std::ref(fssres[id]), std::ref(fssverres[id]), std::ref(hash_macs[id]), malicious)));
                
                delete[] Serial;
                delete[] SerialKey;
            }
            for (uint k = 0; k < num_iterations; k++) {
                for (int i = 0; i < 3; i++) {
                    delete[] Data2[k][i];
                }
                delete[] Delta[k];
                delete[] DataDelta[k];
                delete[] ltk[k];
                delete[] Data2[k];
                delete[] lt_k0[k];
                delete[] lt_k1[k];
            }
            delete[] Data2;
            delete[] lt_k0;
            delete[] lt_k1;
            delete[] b;
            delete[] Delta;
            delete[] DataDelta;
            delete[] ltk;
        }
        int ret_size = 0;
        
        for(int count =0; count < 3; count++){
            auto& rthread = threads[count];
            boost::wait_for_any(rthread);
            if(count == 0){
                auto params = rthread.get();
                ret_size = params[0];
            }
        }
        
        gettimeofday(&end, NULL); // stop timer here
        timer = 1e6 * (end.tv_sec - start.tv_sec) + end.tv_usec - start.tv_usec;
        printf("threads cost: %.3lf ms\n", (double)(timer * 0.001));
        //cout << ret_size << endl;
        //cout << malicious << endl;
        Lint* result = new Lint[ret_size];
        float* fresult;  // query result
        uint64_t verResultSum = 0; 
        uint64_t ResultSum = 0;
        Lint deviation = 3;
        for(uint k=1; k<num_iterations; k++){
            deviation *= 3;
        }
        uint64_t RetCount = 0;
        uint64_t RetSum = 0;
        uint64_t value = 0;
        int offset = 0;
        switch (stoi(AggOp.c_str())){  // 1: SUM; 2: COUNT; 3: AVERAGE; 4: VARIANCE; 5: VALUE;
        case 1:
            for (int i = 0; i < ret_size; i++) {
                value = (fssres[0][i]+fssres[1][i]+fssres[2][i]) & (((Lint)1 << 64) - 1);
                RetSum += ((value>>16) / deviation);
                if(malicious){
                    ResultSum += value;
                    verResultSum += (fssverres[0][i]+fssverres[1][i]+fssverres[2][i]) & (((Lint)1 << 64) - 1);
                }
            }
            result[0] = RetSum;
            break;
        case 2:
            result[0] = (fssres[0][0]+fssres[1][0]+fssres[2][0]) & (((Lint)1 << 64) - 1);
            if(malicious){
                ResultSum = result[0];
                verResultSum = (fssverres[0][0]+fssverres[1][0]+fssverres[2][0]) & (((Lint)1 << 64) - 1);
            }
            result[0] = (result[0]/deviation);
            break;
        case 3:
            for (int i = 1; i < ret_size; i++) {
                value = (fssres[0][i]+fssres[1][i]+fssres[2][i]) & (((Lint)1 << 64) - 1);
                RetSum += ((value>>16) / deviation);
                if(malicious){
                    ResultSum += value;
                    verResultSum += (fssverres[0][i]+fssverres[1][i]+fssverres[2][i]) & (((Lint)1 << 64) - 1);
                }
            }
            RetCount = (fssres[0][0]+fssres[1][0]+fssres[2][0]) & (((Lint)1 << 64) - 1);
            if(malicious){
                ResultSum += RetCount;
                verResultSum += (fssverres[0][0]+fssverres[1][0]+fssverres[2][0]) & (((Lint)1 << 64) - 1);
            }
            result[0] = RetSum*deviation/RetCount;
            break;
        case 4:
            offset = ret_size/2+1;
            for (int i = 1; i < offset; i++) {
                value = (fssres[0][i]+fssres[1][i]+fssres[2][i]) & (((Lint)1 << 64) - 1);
                RetSum += ((value>>16) / deviation);
                if(malicious){
                    ResultSum += value;
                    verResultSum += (fssverres[0][i]+fssverres[1][i]+fssverres[2][i]) & (((Lint)1 << 64) - 1);
                }
            }
            RetCount = (fssres[0][0]+fssres[1][0]+fssres[2][0]) & (((Lint)1 << 64) - 1);
            if(malicious){
                ResultSum += RetCount;
                verResultSum += (fssverres[0][0]+fssverres[1][0]+fssverres[2][0]) & (((Lint)1 << 64) - 1);
            }
            result[1] = RetSum*deviation/RetCount;

            for (int i = offset; i < ret_size; i++) {
                value = (fssres[0][i]+fssres[1][i]+fssres[2][i]) & (((Lint)1 << 64) - 1);
                RetSum += ((value>>32) / deviation);
                if(malicious){
                    ResultSum += value;
                    verResultSum += (fssverres[0][i]+fssverres[1][i]+fssverres[2][i]) & (((Lint)1 << 64) - 1);
                }
            }
            result[2] = RetSum*deviation/RetCount;
            result[0] = result[2] - result[1]*result[1];
            break;
        case 5:
            RetCount = 0;
            for (int i = 0; i < ret_size; i++) {
                result[i] = (fssres[0][i]+fssres[1][i]+fssres[2][i]) & (((Lint)1 << 64) - 1);
                if(malicious){
                    ResultSum += result[i];
                    verResultSum += (fssverres[0][i]+fssverres[1][i]+fssverres[2][i]) & (((Lint)1 << 64) - 1);
                }
                result[RetCount] = (result[i]/deviation/2) >> 16;   // save the valid results
                if(result[RetCount] > 0){
                    RetCount ++;
                }
            }
            break;
        }
        if(malicious){
            if(memcmp(hash_macs[0], hash_macs[1], 32) == 0 && memcmp(hash_macs[0], hash_macs[2], 32) == 0){
                cout << "Rebuild Verification Successful" << endl;
                // char hexstr[32*2 + 1];
                // for (int i = 0; i < 32; i++) {
                //     sprintf(hexstr + i*2, "%02x", hash_macs[0][i]);
                // }
                // hexstr[64] = '\0';
                // std::cout << hexstr << std::endl;
            } else{
                cout << "Rebuild Verification Failed" << endl;
            }
            for(uint k=0; k<num_iterations; k++){
                ResultSum *= sigma;
            }
            if(ResultSum == verResultSum){
                cout << "Verification Successful" << endl;
            } else{
                cout << "Verification Failed" << endl;
            }
        }
        if(AggOp == "5"){
            // if(floatNum){
            //     fresult = new float[ret_size];
            //     convert128ToFloat(result, ret_size, fresult);
            //     for(uint i=size-16; i < size; i++){
            //         cout << "result[" << i << "]=" << fresult[i] << endl;
            //     }
            // } else{
            //     for(uint i=0; i < 4; i++){
            //         cout << "result[" << i << "]=";
            //         print128(result[i]);
            //         cout << endl;
            //     }
            // }
        } else{
            if(floatNum){
                fresult = new float[ret_size];
                convert128ToFloat(result, 1, fresult);
                cout << "result=" << fresult[0] << endl;
            } else{
                cout << "result=";
                print128(result[0]);
                cout << endl;
            }
        }

        for (int i = 0; i < 3; i++) {
            delete[] fssres[i];
            delete[] fssverres[i];
            delete[] hash_macs[i];
        }
        delete[] result;
        if(floatNum){
            delete[] fresult;
        }
    }
    delete[] hash_macs;
    delete[] fssres;
    delete[] fssverres;
}

// 1:create; 2:insert; 3:range query
// ./client config/runtime-config-3 config/client-config