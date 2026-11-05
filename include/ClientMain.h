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

#ifndef MAIN_H_
#define MAIN_H_

#include "client_extension.h"
#include <iostream>
#include <boost/thread.hpp>
#include <boost/bind/bind.hpp>
#include <nlohmann/json.hpp>
#include <omp.h>
using namespace boost::placeholders;

void client_main(int operation, uint size, bool malicious, uint num_iterations, vector<string> IPs, vector<int> Ports, bool floatNum, string filename, bool libfss_optimized);

#endif