//
// Weighted Vegas for MPTCP (draft-xu-mptcp-congestion-control-05).
//

#include "MpTcpWVegas.h"

#include <algorithm>
#include <cmath>
#include <limits>

#include "../MpTcpConnection.h"

namespace inet {
namespace tcp {

Register_Class(MpTcpWVegas);

simsignal_t MpTcpWVegas::alphaSignal = cComponent::registerSignal("wVegasAlpha");
simsignal_t MpTcpWVegas::diffSignal = cComponent::registerSignal("wVegasDiff");
simsignal_t MpTcpWVegas::queueBackoffSignal = cComponent::registerSignal("wVegasQueueBackoff");

void MpTcpWVegas::initialize()
{
    MpTcpReno::initialize();
    totalAlpha = conn->getTcpMain()->par("wVegasTotalAlpha").doubleValue();
    if (!std::isfinite(totalAlpha) || totalAlpha <= 0)
        throw cRuntimeError("wVegasTotalAlpha must be finite and positive");

    baseRtt = SIMTIME_MAX;
    rtoEndSeq.reset();
    resetDelayControl();
}

void MpTcpWVegas::startRound()
{
    if (state->snd_una == state->snd_max)
        roundEndSeq.reset();
    else
        roundEndSeq = state->snd_max;
    roundRttSum = 0.0;
    roundRttSamples = 0;
}

void MpTcpWVegas::resetDelayControl()
{
    roundEndSeq.reset();
    roundRttSum = 0.0;
    roundRttSamples = 0;
    rate = 0.0;
    alpha = std::min(initialAlpha, totalAlpha);
    minQueueDelay = SIMTIME_ZERO;
}

void MpTcpWVegas::dataSent(uint32_t fromseq)
{
    MpTcpReno::dataSent(fromseq);
    if (!roundEndSeq && !state->lossRecovery && !rtoEndSeq)
        startRound();
}

void MpTcpWVegas::rttMeasurementComplete(simtime_t tSent, simtime_t tAcked)
{
    MpTcpReno::rttMeasurementComplete(tSent, tAcked);

    simtime_t rtt = tAcked - tSent;
    if (state->ts_enabled && state->sack_enabled) {
        auto *rexmitQueue = conn->getRexmitQueue();
        if (rexmitQueue->isUpdatedSackEnabled()) {
            // The timestamp callback runs before the ACK removes this region.
            // Prefer its send time to the millisecond-resolution TCP timestamp.
            if (!rexmitQueue->findRegion(state->snd_una))
                return;
            const auto& segment = rexmitQueue->getRegion(state->snd_una);
            if (segment.everRetransmitted || segment.m_deliveredTime == SIMTIME_MAX)
                return;
            if (segment.m_txInFlight > 0)
                rtt = simTime() - segment.m_lastSentTime;
        }
    }
    if (rtt <= SIMTIME_ZERO)
        return;

    baseRtt = std::min(baseRtt, rtt);
    if (roundEndSeq) {
        roundRttSum += rtt.dbl();
        ++roundRttSamples;
    }
}

void MpTcpWVegas::setRecoveryCongestionWindow()
{
    resetDelayControl();
    MpTcpReno::setRecoveryCongestionWindow();
}

void MpTcpWVegas::processRexmitTimer(TcpEventCode& event)
{
    resetDelayControl();
    rtoEndSeq = state->snd_max;
    MpTcpReno::processRexmitTimer(event);
}

void MpTcpWVegas::updateAlpha(double cwndInPackets, simtime_t rtt)
{
    rate = cwndInPackets / rtt.dbl();
    double totalRate = rate;

    auto *metaConnection = check_and_cast<SubflowConnection *>(conn)->getMetaConnection();
    for (auto *subflow : metaConnection->getSubflows()) {
        const auto tcpState = subflow->getFsmState();
        if (subflow == conn || (tcpState != TCP_S_ESTABLISHED && tcpState != TCP_S_CLOSE_WAIT))
            continue;

        const auto *algorithm = dynamic_cast<const MpTcpWVegas *>(subflow->getTcpAlgorithm());
        if (algorithm != nullptr)
            totalRate += algorithm->rate;
    }

    alpha = (rate / totalRate) * totalAlpha;
}

void MpTcpWVegas::adjustCongestionWindowOnAck(bool cwndLimited)
{
    const uint32_t mss = state->snd_mss;
    if (mss == 0)
        return;

    // RTO repair still uses the ordinary Reno ACK path. Start a fresh delay
    // measurement round when cumulative ACKs reach the pre-timeout window.
    if (rtoEndSeq) {
        if (seqLess(state->snd_una, *rtoEndSeq)) {
            MpTcpReno::adjustCongestionWindowOnAck(cwndLimited);
            return;
        }
        rtoEndSeq.reset();
    }

    simtime_t rtt = SIMTIME_ZERO;
    if (!roundEndSeq)
        startRound();
    else if (seqGE(state->snd_una, *roundEndSeq)) {
        if (roundRttSamples > 0)
            rtt = SimTime(roundRttSum / roundRttSamples);
        startRound();
    }

    const bool slowStart = state->snd_cwnd < state->ssthresh;
    if (rtt <= SIMTIME_ZERO) {
        if (slowStart || baseRtt == SIMTIME_MAX)
            MpTcpReno::adjustCongestionWindowOnAck(cwndLimited);
        return;
    }

    const simtime_t queueDelay = std::max(rtt - baseRtt, SIMTIME_ZERO);
    const double cwndInPackets = static_cast<double>(state->snd_cwnd) / mss;
    const double diff = cwndInPackets * queueDelay.raw() / rtt.raw();
    conn->emit(diffSignal, diff);

    if (slowStart) {
        if (diff > gamma)
            state->ssthresh = state->snd_cwnd - mss;
        else
            MpTcpReno::adjustCongestionWindowOnAck(cwndLimited);
        return;
    }

    // Use the last rate reported by each subflow. A subflow refreshes its
    // rate and alpha only when the queue reaches its previous alpha target.
    if (diff >= alpha)
        updateAlpha(cwndInPackets, rtt);
    conn->emit(alphaSignal, alpha);

    if (diff > alpha)
        state->snd_cwnd = std::max(state->snd_cwnd, 2 * mss) - mss;
    else if (diff < alpha && state->snd_cwnd <= std::numeric_limits<uint32_t>::max() - mss)
        state->snd_cwnd += mss;

    // Use a positive delay as the reference so an empty queue cannot trigger
    // a backoff. Measure a new minimum once the queue has had a chance to drain.
    if (queueDelay == SIMTIME_ZERO || minQueueDelay == SIMTIME_ZERO || queueDelay < minQueueDelay)
        minQueueDelay = queueDelay;
    else if (queueDelay - minQueueDelay >= minQueueDelay) {
        const double backoffWindow = (static_cast<double>(state->snd_cwnd) / mss) *
                0.5 * baseRtt.raw() / rtt.raw();
        state->snd_cwnd = std::max(static_cast<uint32_t>(backoffWindow), 1U) * mss;
        minQueueDelay = SIMTIME_ZERO;
        conn->emit(queueBackoffSignal, true);
    }

    // A delay-induced reduction keeps the subflow in congestion avoidance.
    state->ssthresh = std::min(state->ssthresh, state->snd_cwnd);
}

} // namespace tcp
} // namespace inet
