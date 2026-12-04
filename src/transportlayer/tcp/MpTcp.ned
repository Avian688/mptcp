//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
// 
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
// 
// You should have received a copy of the GNU Lesser General Public License
// along with this program.  If not, see http://www.gnu.org/licenses/.
// 

package mptcp.transportlayer.tcp;

import tcppaced.transportlayer.tcp.TcpPaced;

simple MpTcp extends TcpPaced
{
    parameters:
        bool subflowInterfaceBinding = default(true); // false: share the meta address and let IP select logical paths
        bool independentAppConnections = default(false); // Each application socket owns its own meta connection.
        double wVegasTotalAlpha = default(10); // Total wVegas backlog target in packets per MPTCP connection.
        @class("inet::tcp::MpTcp");
        string subflowAlgorithmClass = default(""); // Optional independent subflow controller when using MpTcpMetaCubic.
        string subflowRemoteAddresses = default("");
        int sendQueueLimit @unit(B) = default(4MiB);
        bool sendingEnabled @mutable = default(true);
}
