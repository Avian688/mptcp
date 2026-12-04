//
// Weighted Vegas for MPTCP (draft-xu-mptcp-congestion-control-05).
//

#ifndef TRANSPORTLAYER_TCP_FLAVOURS_MPTCPWVEGAS_H_
#define TRANSPORTLAYER_TCP_FLAVOURS_MPTCPWVEGAS_H_

#include <optional>

#include "MpTcpReno.h"

namespace inet {
namespace tcp {

class INET_API MpTcpWVegas : public MpTcpReno
{
  protected:
    static constexpr double initialAlpha = 2.0;
    static constexpr double gamma = 1.0;
    static simsignal_t alphaSignal;
    static simsignal_t diffSignal;
    static simsignal_t queueBackoffSignal;

    double totalAlpha = 0.0;
    double alpha = initialAlpha;
    double rate = 0.0;
    simtime_t baseRtt = SIMTIME_MAX;
    simtime_t minQueueDelay = SIMTIME_ZERO;
    std::optional<uint32_t> roundEndSeq;
    std::optional<uint32_t> rtoEndSeq;
    double roundRttSum = 0.0;
    uint32_t roundRttSamples = 0;

    void startRound();
    void resetDelayControl();
    void updateAlpha(double cwndInPackets, simtime_t rtt);
    virtual void adjustCongestionWindowOnAck(bool cwndLimited) override;
    virtual void rttMeasurementComplete(simtime_t tSent, simtime_t tAcked) override;
    virtual void setRecoveryCongestionWindow() override;
    virtual void processRexmitTimer(TcpEventCode& event) override;

  public:
    virtual void initialize() override;
    virtual void dataSent(uint32_t fromseq) override;
};

} // namespace tcp
} // namespace inet

#endif
