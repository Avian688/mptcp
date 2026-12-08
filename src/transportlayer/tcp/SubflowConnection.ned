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

import tcppaced.transportlayer.tcp.TcpPacedConnection;

simple SubflowConnection extends TcpPacedConnection
{
    parameters:
        @class("inet::tcp::SubflowConnection");
         
        @signal[additiveIncrease];
        @signal[minRtt];
        @signal[state];
        @signal[pacingGain];
        @signal[paceRate];
        @signal[cwndLimited];
        @signal[liaAlpha];
        @signal[oliaEpsilon];
        @signal[baliaAi];
        @signal[baliaMd];
        @signal[wVegasAlpha](type=double);
        @signal[wVegasDiff](type=double);
        @signal[wVegasQueueBackoff](type=bool);
        
        @signal[roundCount];
        @signal[recover];
        @signal[lossRecovery];
        @signal[highRxt];
        @signal[throughput];
        
        @signal[mDelivered];
        @signal[mFirstSentTime]; 
        @signal[mLastSentTime]; 
        @signal[mbytesInFlight]; 
        @signal[mbytesInFlightTotal]; 
        @signal[mbytesLoss]; 
        @signal[msendElapsed]; 
        @signal[mackElapsed];
        @signal[subflowSendQueueBytes](type=long; unit=B);
        @signal[mpTcpDiagnosticState](type=long);
        @signal[mpTcpDiagnosticSynTimer](type=long);
        @signal[mpTcpDiagnosticPayloadBytes](type=long; unit=B);
        @signal[mpTcpDiagnosticRetransmitBytes](type=long; unit=B);
        @statistic[subflowSendQueueBytes](title="Subflow send queue bytes awaiting first transmission"; record=vector; unit=B; interpolationmode=sample-hold);
        
        @statistic[throughput](record=vector; interpolationmode=sample-hold);
        @statistic[additiveIncrease](record=vector; interpolationmode=sample-hold);
        @statistic[state](record=vector; interpolationmode=sample-hold);
        @statistic[pacingGain](record=vector; interpolationmode=sample-hold);
        @statistic[paceRate](record=vector; interpolationmode=sample-hold);
        @statistic[cwndLimited](record=vector; interpolationmode=sample-hold);
        @statistic[liaAlpha](record=vector; interpolationmode=sample-hold);
        @statistic[oliaEpsilon](record=vector; interpolationmode=sample-hold);
        @statistic[baliaAi](record=vector; interpolationmode=sample-hold);
        @statistic[baliaMd](record=vector; interpolationmode=sample-hold);
        @statistic[wVegasAlpha](record=vector; interpolationmode=sample-hold);
        @statistic[wVegasDiff](record=vector; interpolationmode=sample-hold);
        @statistic[wVegasQueueBackoff](source=count(wVegasQueueBackoff); record=last,vector; interpolationmode=sample-hold);
        @statistic[recover](record=vector; interpolationmode=sample-hold);
        @statistic[lossRecovery](record=vector; interpolationmode=sample-hold);
        @statistic[highRxt](record=vector; interpolationmode=sample-hold);
        
        @statistic[mDelivered](record=vector; interpolationmode=sample-hold);
		@statistic[mFirstSentTime](record=vector; interpolationmode=sample-hold);
		@statistic[mLastSentTime](record=vector; interpolationmode=sample-hold);
		@statistic[mbytesInFlight](record=vector; interpolationmode=sample-hold);
		@statistic[mbytesInFlightTotal](record=vector; interpolationmode=sample-hold);
		@statistic[mbytesLoss](record=vector; interpolationmode=sample-hold);
		@statistic[msendElapsed](record=vector; interpolationmode=sample-hold);
		@statistic[mackElapsed](record=vector; interpolationmode=sample-hold);
}
