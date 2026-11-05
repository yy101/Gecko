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

#ifndef RING_H
#define RING_H

typedef __uint128_t Lint; // for ring size in [63,126];
// typedef unsigned long Lint; // for ring size in [31,62];
// typedef unsigned Lint; // for ring size in [1,30]; 

typedef long long int sLint; // for ring size in [31,62];
// typedef long int sLint; // for ring size in [1,30]; 

struct u256 {          // for ring size in [127,254];
    __uint128_t v[2]; // v[0]=low 128, v[1]=high 128
};

struct d_vec{
        Lint* d0;
        Lint* d1;
        Lint* d2;
};

struct d_vec_256{
        u256* d0;
        u256* d1;
        u256* d2;
};

#endif // RING_H