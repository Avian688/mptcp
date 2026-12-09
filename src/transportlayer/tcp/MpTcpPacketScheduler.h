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

#ifndef TRANSPORTLAYER_TCP_MPTCPPACKETSCHEDULER_H_
#define TRANSPORTLAYER_TCP_MPTCPPACKETSCHEDULER_H_

#include <cstdint>
#include <map>
#include <string>

namespace inet {
namespace tcp {

class MpTcpConnection;
class SubflowConnection;

class MpTcpPacketScheduler
{
  public:
    static constexpr uint32_t DEFAULT_SEND_BURST_SIZE = 65428;
    // Give a continuously eligible path a one-segment turn after this many
    // other burst selections. This is an opportunity bound, not a timer.
    static constexpr uint32_t CWND_MAX_SKIPPED_BURSTS = 1600000;

    explicit MpTcpPacketScheduler(MpTcpConnection *connection = nullptr);

    virtual ~MpTcpPacketScheduler() = default;

    void setConnection(MpTcpConnection *connection);

    void setSchedulingMode(const char *mode);

    const std::string& getSchedulingMode() const { return schedulingMode; }

    bool usesDirectPullMode() const;

    bool usesLowestRttScheduling() const;

    virtual bool usesCwndBoundedScheduling() const;

    /** Shared admission cap for new data and timer reinjection. */
    virtual uint32_t getBoundedAssignmentSpace(SubflowConnection *subflow, uint32_t segmentBytes) const;

    SubflowConnection *schedulePacket(SubflowConnection *requester, uint32_t bytes);

    /** Push newly available meta-level data through the selected scheduler. */
    void pushPendingData(uint32_t bytes);

    virtual SubflowConnection *selectRetransmissionSubflow(SubflowConnection *source, uint32_t bytes,
                                                   bool requireIdle = true) const;

    void forgetSubflow(SubflowConnection *subflow);

  protected:
    SubflowConnection *scheduleDefault(SubflowConnection *requester, uint32_t bytes);

    virtual SubflowConnection *selectDefaultSubflow(uint32_t bytes);

    SubflowConnection *selectCwndBoundedSubflow(uint32_t bytes);

    // Opt-in schedulers can redirect an admissible defaultCwnd selection.
    virtual SubflowConnection *redirectCwndBoundedSubflow(SubflowConnection *preferred, uint32_t bytes);

    SubflowConnection *scheduleLowestRtt(SubflowConnection *requester, uint32_t bytes);

    double getAveragePacingRate(SubflowConnection *subflow);

    void startBurst(SubflowConnection *subflow, uint32_t queuedBytesBeforeEnqueue,
                    double currentPacingRate, uint32_t burstLimit = DEFAULT_SEND_BURST_SIZE);

    void consumeBurst(uint32_t bytes);

    MpTcpConnection *connection = nullptr;
    std::string schedulingMode = "default";
    SubflowConnection *lastSubflow = nullptr;
    uint32_t remainingBurstBytes = 0;
    std::map<SubflowConnection *, double> avgPacingRates;
    std::map<SubflowConnection *, uint32_t> skippedCwndBursts;
};

} // namespace tcp
} // namespace inet

#endif // TRANSPORTLAYER_TCP_MPTCPPACKETSCHEDULER_H_
