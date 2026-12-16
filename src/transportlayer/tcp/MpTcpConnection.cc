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

#include <algorithm>
#include <iterator>
#include <limits>
#include <string>

#include "inet/networklayer/common/L3AddressResolver.h"
#include "inet/networklayer/contract/IInterfaceTable.h"

#include "MpTcpConnection.h"
#include "MpTcp.h"
namespace inet {
namespace tcp {

Define_Module(MpTcpConnection);

namespace {
constexpr uint32_t DEFAULT_MPTCP_SEND_QUEUE_LIMIT = 4U * 1024U * 1024U;
constexpr uint8_t DEFAULT_MPTCP_STALE_LOSS_COUNT = 4;
}

simsignal_t MpTcpConnection::holBlockedBytesSignal = registerSignal("holBlockedBytes");
simsignal_t MpTcpConnection::metaExpectedDsnSignal = registerSignal("metaExpectedDsn");
simsignal_t MpTcpConnection::metaArrivedDsnStartSignal = registerSignal("metaArrivedDsnStart");
simsignal_t MpTcpConnection::metaDsnGapBytesSignal = registerSignal("metaDsnGapBytes");
simsignal_t MpTcpConnection::metaReinjectedBytesSignal = registerSignal("metaReinjectedBytes");
simsignal_t MpTcpConnection::metaReinjectionsSignal = registerSignal("metaReinjections");

MpTcpConnection::MpTcpConnection() : packetScheduler(std::make_unique<MpTcpPacketScheduler>(this)), flowScheduler(this)
{
}

MpTcpConnection::~MpTcpConnection() {
    cancelMetaRexmitTimer();
    delete metaRexmitTimer;
    if (metaRemovalTimer != nullptr && metaRemovalTimer->isScheduled())
        cancelEvent(metaRemovalTimer);
    delete metaRemovalTimer;
    cancelAndDelete(metaCloseTimer);
}

bool MpTcpConnection::processTimer(cMessage *msg)
{
    if (msg == metaRemovalTimer)
        return false;

    if (msg == metaCloseTimer) {
        if (!canCloseSubflows())
            return true;
        startSubflowClose();
        return performStateTransition(TCP_E_CLOSE);
    }

    if (msg == metaRexmitTimer) {
        processMetaRexmitTimer();
        return true;
    }

    if (flowScheduler.processTimer(msg))
        return true;

    return TcpPacedConnection::processTimer(msg);
}

void MpTcpConnection::process_OPEN_ACTIVE(TcpEventCode& event, TcpCommand *tcpCommand, cMessage *msg)
{
    TcpOpenCommand *openCmd = check_and_cast<TcpOpenCommand *>(tcpCommand);
    L3Address localAddr, remoteAddr;
    int localPort, remotePort;

    switch (fsm.getState()) {
        case TCP_S_INIT:
            initConnection(openCmd);

            // store local/remote socket
            state->active = true;
            localAddr = openCmd->getLocalAddr();
            remoteAddr = openCmd->getRemoteAddr();
            localPort = openCmd->getLocalPort();
            remotePort = openCmd->getRemotePort();

            //TODO ADD InterfaceReq TO EACH PACKET FOR CERTAIN INTERFACES.

            state->sack_support = false;

            if (remoteAddr.isUnspecified() || remotePort == -1)
                throw cRuntimeError(tcpMain, "Error processing command OPEN_ACTIVE: remote address and port must be specified");

            if (localPort == -1) {
                localPort = tcpMain->getEphemeralPort();
                EV_DETAIL << "Assigned ephemeral port " << localPort << "\n";
            }

            this->localAddr = localAddr;
            this->remoteAddr = remoteAddr;
            this->localPort = localPort;
            this->remotePort = remotePort;

            EV_DETAIL << "OPEN: " << localAddr << ":" << localPort << " --> " << remoteAddr << ":" << remotePort << "\n";

            //create new subflow here, and then initiate next methods in said subflow
            // send initial SYN
            //addSubflow(true);
            selectInitialSeqNum();
            setUpSyn();
            flowScheduler.createInitialSubflows();
            //sendSyn();
            //startSynRexmitTimer();
            //scheduleAfter(TCP_TIMEOUT_CONN_ESTAB, connEstabTimer);
            break;

        default:
            throw cRuntimeError(tcpMain, "Error processing command OPEN_ACTIVE: connection already exists");
    }

    delete openCmd;
    delete msg;
}

void MpTcpConnection::process_OPEN_PASSIVE(TcpEventCode& event, TcpCommand *tcpCommand, cMessage *msg)
{
    TcpOpenCommand *openCmd = check_and_cast<TcpOpenCommand *>(tcpCommand);

    switch (fsm.getState()) {
        case TCP_S_INIT:
            initConnection(openCmd);

            state->active = false;
            state->fork = openCmd->getFork();
            localAddr = openCmd->getLocalAddr();
            localPort = openCmd->getLocalPort();
            remoteAddr = L3Address();
            remotePort = -1;

            if (localPort == -1)
                throw cRuntimeError(tcpMain, "Error processing command OPEN_PASSIVE: local port must be specified");

            EV_DETAIL << "Starting to listen on: " << localAddr << ":" << localPort << "\n";

            tcpMain->addSockPair(this, localAddr, L3Address(), localPort, -1);
            flowScheduler.createInitialSubflows();
            break;

        default:
            throw cRuntimeError(tcpMain, "Error processing command OPEN_PASSIVE: connection already exists");
    }

    delete openCmd;
    delete msg;
}

void MpTcpConnection::setUpSyn()
{
    // create segment
    const auto& tcpHeader = makeShared<TcpHeader>();
    tcpHeader->setSequenceNo(state->iss);
    tcpHeader->setSynBit(true);
    updateRcvWnd();
    tcpHeader->setWindow(state->rcv_wnd);

    state->snd_max = state->snd_nxt = state->iss + 1;

    // ECN
    if (state->ecnWillingness) {
        tcpHeader->setEceBit(true);
        tcpHeader->setCwrBit(true);
        state->ecnSynSent = true;
        EV << "ECN-setup SYN packet sent\n";
    }
    else {
        // rfc 3168 page 16:
        // A host that is not willing to use ECN on a TCP connection SHOULD
        // clear both the ECE and CWR flags in all non-ECN-setup SYN and/or
        // SYN-ACK packets that it sends to indicate this unwillingness.
        tcpHeader->setEceBit(false);
        tcpHeader->setCwrBit(false);
        state->ecnSynSent = false;
//        EV << "non-ECN-setup SYN packet sent\n";
    }

    // write header options
    writeHeaderOptions(tcpHeader);

    //Scrap header, only update values as needed
}

void MpTcpConnection::setUpSynAck()
{
    updateRcvWnd();
    state->snd_max = state->snd_nxt = state->iss + 1;
}

void MpTcpConnection::addSubflow(SubflowConnection* subflowConn)
{
    if (std::find(m_subflows.begin(), m_subflows.end(), subflowConn) == m_subflows.end()) // @suppress("Function cannot be instantiated")
        m_subflows.push_back(subflowConn);
}

void MpTcpConnection::removeSubflow(SubflowConnection *subflowConn)
{
    auto it = std::find(m_subflows.begin(), m_subflows.end(), subflowConn); // @suppress("Function cannot be instantiated")
    if (it != m_subflows.end())
        m_subflows.erase(it);

    packetScheduler->forgetSubflow(subflowConn);
    flowScheduler.forgetSubflow(subflowConn);
}

void MpTcpConnection::subflowStateChange(SubflowConnection *subflowConn, const TcpEventCode& event, int oldState, int newState)
{
    Enter_Method("subflowStateChange");

    flowScheduler.subflowStateChanged(subflowConn, oldState, newState);

    if (teardownInProgress || issuingSubflowClose) {
        if (newState == TCP_S_CLOSED)
            removeSubflow(subflowConn);
        return;
    }

    // A managed subflow has no application socket. Its sendToApp() discards
    // the TCP timeout/reset, and mirroring the FSM event alone would produce
    // only CLOSED (or no indication at all for retransmission exhaustion).
    // Only the master can fail the application connection. A passive timeout
    // returning to LISTEN is still recoverable for a reusable listener.
    const bool master = subflowConn && subflowConn->getIsMaster();
    const bool expiredListener = master && oldState == TCP_S_SYN_RCVD && newState == TCP_S_LISTEN &&
            event == TCP_E_TIMEOUT_CONN_ESTAB && !state->fork && tcpMain->par("independentAppConnections").boolValue();
    const bool timedOut = event == TCP_E_TIMEOUT_CONN_ESTAB || event == TCP_E_ABORT;
    const bool reset = event == TCP_E_RCV_RST || event == TCP_E_RCV_UNEXP_SYN;
    if (expiredListener || (master && newState == TCP_S_CLOSED && (timedOut || reset))) {
        if (newState == TCP_S_CLOSED)
            removeSubflow(subflowConn);
        sendIndicationToApp(timedOut ? TCP_I_TIMED_OUT : TCP_I_CONNECTION_RESET);
        // ABORT suppresses the extra CLOSED indication. Defer group deletion
        // until the subflow has returned from its own state transition.
        performStateTransition(TCP_E_ABORT);
        scheduleMetaRemoval();
        prepareForRemoval();
        return;
    }

    if (subflowConn != nullptr && subflowConn->getIsMaster() && newState == TCP_S_CLOSED)
        closeSubflows(subflowConn);

    if (subflowConn != nullptr && !subflowConn->getIsMaster() && oldState != TCP_S_CLOSED && newState == TCP_S_CLOSED)
        retransmitOutstandingSubflowData(subflowConn);

    if (newState == TCP_S_CLOSED)
        removeSubflow(subflowConn);

    if (subflowConn != nullptr && subflowConn->getIsMaster() && oldState != newState &&
            event != TCP_E_OPEN_ACTIVE && event != TCP_E_OPEN_PASSIVE)
    {
        if (!performStateTransition(event))
            scheduleMetaRemoval();
    }

    // established() is called while the subflow FSM is still in its SYN
    // state, when the packet scheduler must not select it. Retry after the
    // transition so a newly usable path need not wait for another path's ACK.
    if (oldState != newState && newState == TCP_S_ESTABLISHED)
        packetScheduler->pushPendingData(state->snd_mss);
}

TcpEventCode MpTcpConnection::processSegmentInSynSent(Packet *tcpSegment, const Ptr<const TcpHeader>& tcpHeader, L3Address srcAddr, L3Address destAddr)
{
    EV_DETAIL << "Processing segment in SYN_SENT\n";

    //"
    // first check the ACK bit
    //
    //   If the ACK bit is set
    //
    //     If SEG.ACK =< ISS, or SEG.ACK > SND.NXT, send a reset (unless
    //     the RST bit is set, if so drop the segment and return)
    //
    //       <SEQ=SEG.ACK><CTL=RST>
    //
    //     and discard the segment.  Return.
    //
    //     If SND.UNA =< SEG.ACK =< SND.NXT then the ACK is acceptable.
    //"
    if (tcpHeader->getAckBit()) {
        if (seqLE(tcpHeader->getAckNo(), state->iss) || seqGreater(tcpHeader->getAckNo(), state->snd_nxt)) {
            if (tcpHeader->getRstBit())
                EV_DETAIL << "ACK+RST bit set but wrong AckNo, ignored\n";
            else {
                EV_DETAIL << "ACK bit set but wrong AckNo, sending RST\n";
                sendRst(tcpHeader->getAckNo(), destAddr, srcAddr, tcpHeader->getDestPort(), tcpHeader->getSrcPort());
            }
            return TCP_E_IGNORE;
        }

        EV_DETAIL << "ACK bit set, AckNo acceptable\n";
    }

    //"
    // second check the RST bit
    //
    //   If the RST bit is set
    //
    //     If the ACK was acceptable then signal the user "error:
    //     connection reset", drop the segment, enter CLOSED state,
    //     delete TCB, and return.  Otherwise (no ACK) drop the segment
    //     and return.
    //"
    if (tcpHeader->getRstBit()) {
        if (tcpHeader->getAckBit()) {
            EV_DETAIL << "RST+ACK: performing connection reset\n";
            sendIndicationToApp(TCP_I_CONNECTION_RESET);

            return TCP_E_RCV_RST;
        }
        else {
            EV_DETAIL << "RST without ACK: dropping segment\n";

            return TCP_E_IGNORE;
        }
    }

    //"
    // third check the security and precedence -- not done
    //
    // fourth check the SYN bit
    //
    //   This step should be reached only if the ACK is ok, or there is
    //   no ACK, and it the segment did not contain a RST.
    //
    //   If the SYN bit is on and the security/compartment and precedence
    //   are acceptable then,
    //"
    if (tcpHeader->getSynBit()) {
        //
        //   RCV.NXT is set to SEG.SEQ+1, IRS is set to
        //   SEG.SEQ.  SND.UNA should be advanced to equal SEG.ACK (if there
        //   is an ACK), and any segments on the retransmission queue which
        //   are thereby acknowledged should be removed.
        //
        state->rcv_nxt = tcpHeader->getSequenceNo() + 1;
        state->rcv_adv = state->rcv_nxt + state->rcv_wnd;

        emit(rcvAdvSignal, state->rcv_adv);

        state->irs = tcpHeader->getSequenceNo();
        receiveQueue->init(state->rcv_nxt);

        if (tcpHeader->getAckBit()) {
            state->snd_una = tcpHeader->getAckNo();
            sendQueue->discardUpTo(state->snd_una);
            enqueueData();
            if (state->sack_enabled)
                rexmitQueue->discardUpTo(state->snd_una);

            // although not mentioned in RFC 793, seems like we have to pick up
            // initial snd_wnd from the segment here.
            updateWndInfo(tcpHeader, true);
        }

        // Not needed as local IP address should have been learnt already
        //tcpMain->updateSockPair(this, destAddr, srcAddr, tcpHeader->getDestPort(), tcpHeader->getSrcPort());

        //"
        //   If SND.UNA > ISS (our SYN has been ACKed), change the connection
        //   state to ESTABLISHED, form an ACK segment
        //
        //     <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
        //
        //   and send it.  Data or controls which were queued for
        //   transmission may be included.  If there are other controls or
        //   text in the segment then continue processing at the sixth step
        //   below where the URG bit is checked, otherwise return.
        //"
        if (seqGreater(state->snd_una, state->iss)) {
            EV_INFO << "SYN+ACK bits set, connection established.\n";

            // RFC says "continue processing at the sixth step below where
            // the URG bit is checked". Those steps deal with: URG, segment text
            // (and PSH), and FIN.
            // Now: URG and PSH we don't support yet; in SYN+FIN we ignore FIN;
            // with segment text we just take it easy and put it in the receiveQueue
            // -- we'll forward it to the user when more data arrives.
            if (tcpHeader->getFinBit())
                EV_DETAIL << "SYN+ACK+FIN received: ignoring FIN\n";

            if (B(tcpSegment->getByteLength()) > tcpHeader->getHeaderLength()) {
                updateRcvQueueVars();

                if (hasEnoughSpaceForSegmentInReceiveQueue(tcpSegment, tcpHeader)) { // enough freeRcvBuffer in rcvQueue for new segment?
                    //receiveQueue->insertBytesFromSegment(tcpSegment, tcpHeader); // TODO forward to app, etc.
                    uint32_t dsn = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber();
                    uint32_t payloadLength = tcpSegment->getByteLength() - B(tcpHeader->getHeaderLength()).get();
                    receivedChunk(dsn, dsn + payloadLength);
                }
                else { // not enough freeRcvBuffer in rcvQueue for new segment
                    state->tcpRcvQueueDrops++; // update current number of tcp receive queue drops

                    emit(tcpRcvQueueDropsSignal, state->tcpRcvQueueDrops);

                    EV_WARN << "RcvQueueBuffer has run out, dropping segment\n";
                    return TCP_E_IGNORE;
                }
            }

            if (tcpHeader->getUrgBit() || tcpHeader->getPshBit())
                EV_DETAIL << "Ignoring URG and PSH bits in SYN+ACK\n"; // TODO

            if (tcpHeader->getHeaderLength() > TCP_MIN_HEADER_LENGTH) // Header options present?
                readHeaderOptions(tcpHeader);

            // notify tcpAlgorithm (it has to send ACK of SYN) and app layer
            state->ack_now = true;
            tcpAlgorithm->established(true);
            tcpMain->emit(Tcp::tcpConnectionAddedSignal, this);
            sendEstabIndicationToApp();

            // ECN
            if (state->ecnSynSent) {
                if (tcpHeader->getEceBit() && !tcpHeader->getCwrBit()) {
                    state->ect = true;
                    EV << "ECN-setup SYN-ACK packet was received... ECN is enabled.\n";
                }
                else {
                    state->ect = false;
                    EV << "non-ECN-setup SYN-ACK packet was received... ECN is disabled.\n";
                }
                state->ecnSynSent = false;
            }
            else {
                state->ect = false;
                if (tcpHeader->getEceBit() && !tcpHeader->getCwrBit())
                    EV << "ECN-setup SYN-ACK packet was received... ECN is disabled.\n";
            }

            // This will trigger transition to ESTABLISHED. Timers and notifying
            // app will be taken care of in stateEntered().
            return TCP_E_RCV_SYN_ACK;
        }

        //"
        //   Otherwise enter SYN-RECEIVED, form a SYN,ACK segment
        //
        //     <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>
        //
        //   and send it.  If there are other controls or text in the
        //   segment, queue them for processing after the ESTABLISHED state
        //   has been reached, return.
        //"
        EV_INFO << "SYN bit set: sending SYN+ACK\n";
        state->snd_max = state->snd_nxt = state->iss;
        setUpSynAck();
        startSynRexmitTimer();

        // Note: code below is similar to processing SYN in LISTEN.

        // For consistency with that code, we ignore SYN+FIN here
        if (tcpHeader->getFinBit())
            EV_DETAIL << "SYN+FIN received: ignoring FIN\n";

        // We don't send text in SYN or SYN+ACK, but accept it. Otherwise
        // there isn't much left to do: RST, SYN, ACK, FIN got processed already,
        // so there's only URG and PSH left to handle.
        if (B(tcpSegment->getByteLength()) > tcpHeader->getHeaderLength()) {
            updateRcvQueueVars();

            if (hasEnoughSpaceForSegmentInReceiveQueue(tcpSegment, tcpHeader)) { // enough freeRcvBuffer in rcvQueue for new segment?
                receiveQueue->insertBytesFromSegment(tcpSegment, tcpHeader); // TODO forward to app, etc.
                uint32_t dsn = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber();
                uint32_t payloadLength = tcpSegment->getByteLength() - B(tcpHeader->getHeaderLength()).get();
                receivedChunk(dsn, dsn + payloadLength);
            }
            else { // not enough freeRcvBuffer in rcvQueue for new segment
                state->tcpRcvQueueDrops++; // update current number of tcp receive queue drops

                emit(tcpRcvQueueDropsSignal, state->tcpRcvQueueDrops);

                EV_WARN << "RcvQueueBuffer has run out, dropping segment\n";
                return TCP_E_IGNORE;
            }
        }

        if (tcpHeader->getUrgBit() || tcpHeader->getPshBit())
            EV_DETAIL << "Ignoring URG and PSH bits in SYN\n"; // TODO

        return TCP_E_RCV_SYN;
    }

    //"
    // fifth, if neither of the SYN or RST bits is set then drop the
    // segment and return.
    //"
    return TCP_E_IGNORE;
}

TcpEventCode MpTcpConnection::processSegmentInListen(Packet *tcpSegment, const Ptr<const TcpHeader>& tcpHeader, L3Address srcAddr, L3Address destAddr)
{
    EV_DETAIL << "Processing segment in LISTEN\n";
    //"
    // first check for an RST
    //   An incoming RST should be ignored.  Return.
    //"
    if (tcpHeader->getRstBit()) {
        EV_INFO << "RST bit set: dropping segment\n";
        return TCP_E_IGNORE;
    }

    //"
    // second check for an ACK
    //    Any acknowledgment is bad if it arrives on a connection still in
    //    the LISTEN state.  An acceptable reset segment should be formed
    //    for any arriving ACK-bearing segment.  The RST should be
    //    formatted as follows:
    //
    //      <SEQ=SEG.ACK><CTL=RST>
    //
    //    Return.
    //"
    if (tcpHeader->getAckBit()) {
        EV_INFO << "ACK bit set: dropping segment and sending RST\n";
        sendRst(tcpHeader->getAckNo(), destAddr, srcAddr, tcpHeader->getDestPort(), tcpHeader->getSrcPort());
        return TCP_E_IGNORE;
    }

    //"
    // third check for a SYN
    //"
    if (tcpHeader->getSynBit()) {
        if (tcpHeader->getFinBit()) {
            // Looks like implementations vary on how to react to SYN+FIN.
            // Some treat it as plain SYN (and reply with SYN+ACK), some send RST+ACK.
            // Let's just do the former here.
            EV_INFO << "SYN+FIN received: ignoring FIN\n";
        }

        EV_DETAIL << "SYN bit set: filling in foreign socket and sending SYN+ACK\n";

        //"
        // If the listen was not fully specified (i.e., the foreign socket was not
        // fully specified), then the unspecified fields should be filled in now.
        //"
        //
        // Also, we may need to fork, in order to leave another connection
        // LISTENing on the port. Note: forking will change our socketId.
        //Dont need to do since we do not clone connections - tcpMain->updateSockPair(this, destAddr, srcAddr, tcpHeader->getDestPort(), tcpHeader->getSrcPort());
        return processSynInListen(tcpSegment, tcpHeader, srcAddr, destAddr);
    }
    //!!Removed Forking from initial implementation, as we create a subflowConnection socket for each subflow!!


    //"
    //  fourth other text or control
    //   So you are unlikely to get here, but if you do, drop the segment, and return.
    //"
    EV_WARN << "Unexpected segment: dropping it\n";
    return TCP_E_IGNORE;
}

void MpTcpConnection::process_SEND(TcpEventCode& event, TcpCommand *tcpCommand, cMessage *msg)
{
    // FIXME how to support PUSH? One option is to treat each SEND as a unit of data,
    // and set PSH at SEND boundaries
    Packet *packet = check_and_cast<Packet *>(msg);
    switch (fsm.getState()) {
        case TCP_S_INIT:
            throw cRuntimeError(tcpMain, "Error processing command SEND: connection not open");

        case TCP_S_LISTEN:
            EV_DETAIL << "SEND command turns passive open into active open, sending initial SYN\n";
            state->active = true;
            selectInitialSeqNum();
            sendSyn();
            startSynRexmitTimer();
            scheduleAfter(TCP_TIMEOUT_CONN_ESTAB, connEstabTimer);
            sendQueue->enqueueAppData(packet); // queue up for later
            EV_DETAIL << sendQueue->getBytesAvailable(state->snd_una) << " bytes in queue\n";
            break;

        case TCP_S_SYN_RCVD:
        case TCP_S_SYN_SENT:
            EV_DETAIL << "Queueing up data for sending later.\n";
            sendQueue->enqueueAppData(packet); // queue up for later
            EV_DETAIL << sendQueue->getBytesAvailable(state->snd_una) << " bytes in queue\n";
            packetScheduler->pushPendingData(state->snd_mss);

            break;

        case TCP_S_ESTABLISHED:
        case TCP_S_CLOSE_WAIT:
            sendQueue->enqueueAppData(packet);
            EV_DETAIL << sendQueue->getBytesAvailable(state->snd_una) << " bytes in queue, plus "
                      << (state->snd_max - state->snd_una) << " bytes unacknowledged\n";
            // Linux schedules application writes at the meta socket. A
            // congested master must not gate writes to another usable path.
            packetScheduler->pushPendingData(state->snd_mss);
            break;

        case TCP_S_LAST_ACK:
        case TCP_S_FIN_WAIT_1:
        case TCP_S_FIN_WAIT_2:
        case TCP_S_CLOSING:
        case TCP_S_TIME_WAIT:
            throw cRuntimeError(tcpMain, "Error processing command SEND: connection closing");
    }

    if ((state->sendQueueLimit > 0) && (sendQueue->getBytesAvailable(state->snd_una) > state->sendQueueLimit))
        state->queueUpdate = false;
}

void MpTcpConnection::process_CLOSE(TcpEventCode& event, TcpCommand *tcpCommand, cMessage *msg)
{
    delete tcpCommand;
    delete msg;

    switch (fsm.getState()) {
        case TCP_S_INIT:
        case TCP_S_LISTEN:
        case TCP_S_SYN_SENT:
            startSubflowClose();
            break;

        case TCP_S_SYN_RCVD:
        case TCP_S_ESTABLISHED:
        case TCP_S_CLOSE_WAIT:
            state->send_fin = true;
            state->snd_fin_seq = sendQueue->getBufferEndSeq();
            if (canCloseSubflows())
                startSubflowClose();
            else {
                EV_DETAIL << "Deferring MPTCP close until all payload is acknowledged at data level\n";
                event = TCP_E_IGNORE;
                // The close request allows the scheduler to assign a final short segment.
                packetScheduler->pushPendingData(state->snd_mss);
            }
            break;

        case TCP_S_FIN_WAIT_1:
        case TCP_S_FIN_WAIT_2:
        case TCP_S_CLOSING:
        case TCP_S_LAST_ACK:
        case TCP_S_TIME_WAIT:
            throw cRuntimeError(tcpMain, "Duplicate CLOSE command: connection already closing");
    }
}

void MpTcpConnection::process_ABORT(TcpEventCode& event, TcpCommand *tcpCommand, cMessage *msg)
{
    // The meta connection has no wire-level TCP path of its own. Once the
    // command closes it, MpTcp removes its subflows as one connection group.
    delete tcpCommand;
    delete msg;
}

bool MpTcpConnection::canCloseSubflows() const
{
    if (!state->send_fin || teardownInProgress || subflowCloseStarted || fsm.getState() == TCP_S_CLOSED)
        return false;

    // Keep the TCP write queues open for reinjection until DATA_ACKs have
    // retired all meta payload. The empty-queue check also covers a side
    // that never sent data and has no payload ACK to wait for.
    return sendQueue->getBufferStartSeq() == state->snd_fin_seq &&
            sendQueue->getBufferEndSeq() == state->snd_fin_seq;
}

void MpTcpConnection::startSubflowClose()
{
    if (subflowCloseStarted)
        return;

    subflowCloseStarted = true;
    closeSubflows();
}

void MpTcpConnection::closeSubflows(SubflowConnection *exceptSubflow)
{
    // Closing a sibling can synchronously call back into subflowStateChange().
    issuingSubflowClose = true;
    try {
        flowScheduler.closeAllSubflows(exceptSubflow);
    }
    catch (...) {
        issuingSubflowClose = false;
        throw;
    }
    issuingSubflowClose = false;
}

uint32_t MpTcpConnection::sendSegment(uint32_t bytes)
{ //MpTcpConnection shouldnt send packets! Subflows control this.
    Enter_Method_Silent("sendSegment");

    if (getPendingRecoveryBytes() > 0) {
        ASSERT(bytes <= getPendingRecoveryBytes());
        const uint32_t dsn = recoveryDsn;
        recoveryDsn += bytes;
        metaReinjectedBytes += bytes;
        metaReinjections++;
        emit(metaReinjectedBytesSignal, metaReinjectedBytes);
        emit(metaReinjectionsSignal, metaReinjections);
        // Reassign the original DSN without consuming the connection window
        // twice or moving the high-water mark backwards.
        armMetaRexmitTimer(false);
        return dsn;
    }

    uint32_t old_snd_nxt = state->snd_nxt;
    state->snd_nxt += bytes;

    if (state->afterRto && seqGE(state->snd_nxt, state->snd_max))
            state->afterRto = false;

    if (seqGreater(state->snd_nxt, state->snd_max))
            state->snd_max = state->snd_nxt;

    emit(sndNxtSignal, state->snd_nxt);
    armMetaRexmitTimer(false);
    return old_snd_nxt;
}

uint32_t MpTcpConnection::getSegment(uint32_t bytes)
{
    if (teardownInProgress || issuingSubflowClose || fsm.getState() == TCP_S_CLOSED)
        return 0;

    // Failover is retransmission of admitted data, so it must work with a
    // full meta send buffer/window and after application sending is stopped.
    if (getPendingRecoveryBytes() > 0)
        return std::min(bytes, getPendingRecoveryBytes());

    if (!tcpMain->par("sendingEnabled").boolValue())
        return 0;

    const uint32_t bytesAvailable = sendQueue->getBytesAvailable(state->snd_max);
    return std::min({bytes, bytesAvailable, getSendWindowRemaining(), getSendBufferRemaining()});
}

bool MpTcpConnection::nextUnsentSeg(uint32_t& seqNum)
{
    const uint32_t schedulableBytes = getSegment(state->snd_mss);
    if (schedulableBytes == 0 ||
            (schedulableBytes < state->snd_mss && !canSchedulePartialSegment(schedulableBytes)))
        return false;

    seqNum = state->snd_max;
    return true;
}

void MpTcpConnection::prepareForRemoval()
{
    Enter_Method_Silent("prepareForRemoval");

    if (teardownInProgress)
        return;

    teardownInProgress = true;
    cancelMetaRexmitTimer();
    if (metaCloseTimer != nullptr && metaCloseTimer->isScheduled())
        cancelEvent(metaCloseTimer);
    flowScheduler.cancelPendingSubflowCreations();
}

void MpTcpConnection::removeClosedSubflow(SubflowConnection *subflow)
{
    Enter_Method_Silent("removeClosedSubflow");

    if (subflow != nullptr && subflow->getFsmState() == TCP_S_CLOSED)
        tcpMain->removeConnection(subflow);
}

uint32_t MpTcpConnection::getBytesAvailable()
{
    if (getPendingRecoveryBytes() > 0)
        return getPendingRecoveryBytes();

    return sendQueue->getBytesAvailable(state->snd_max);
}

uint32_t MpTcpConnection::getPendingRecoveryBytes() const
{
    return seqLess(recoveryDsn, recoveryEndDsn) ? recoveryEndDsn - recoveryDsn : 0;
}

void MpTcpConnection::requeueOutstandingData()
{
    if (state == nullptr || sendQueue == nullptr || teardownInProgress)
        return;

    // Linux __mptcp_retransmit_pending_data() resets the pending cursor to
    // the head of the entire data-level retransmit queue, including bytes
    // still waiting in a subflow's TCP write queue. Keep a separate cursor
    // here because INET uses snd_max/snd_nxt for ACK validation and budgets.
    // Only bytes still retained in the payload queue can be reassigned.
    const uint32_t queueStart = sendQueue->getBufferStartSeq();
    const uint32_t queueEnd = sendQueue->getBufferEndSeq();
    recoveryDsn = seqLess(state->snd_una, queueStart) ? queueStart : state->snd_una;
    recoveryEndDsn = seqGreater(state->snd_max, queueEnd) ? queueEnd : state->snd_max;
    if (state->send_fin && seqGreater(recoveryEndDsn, state->snd_fin_seq))
        recoveryEndDsn = state->snd_fin_seq;
    if (!seqLess(recoveryDsn, recoveryEndDsn))
        recoveryDsn = recoveryEndDsn;
}

uint32_t MpTcpConnection::getSendWindowRemaining() const
{
    // The meta socket is not itself carried over the wire, so it does not
    // negotiate TCP window scaling. Its snd_wnd therefore contains the
    // unscaled master-subflow SYN window (normally 65535 bytes). Use the
    // configured data-level receive-buffer contract here; each subflow still
    // enforces its independently negotiated TCP send window.
    const uint32_t dataWindow = state->maxRcvBuffer;
    const uint32_t outstandingBytes = state->snd_nxt - state->snd_una;
    if (outstandingBytes >= dataWindow)
        return 0;

    return dataWindow - outstandingBytes;
}

uint32_t MpTcpConnection::getSendBufferRemaining() const
{
    const uint32_t sendBufferLimit = state->sendQueueLimit > 0 ?
            state->sendQueueLimit : DEFAULT_MPTCP_SEND_QUEUE_LIMIT;
    const uint32_t outstandingBytes = state->snd_nxt - state->snd_una;
    return outstandingBytes < sendBufferLimit ? sendBufferLimit - outstandingBytes : 0;
}

uint32_t MpTcpConnection::getDataAck() const
{
    if (state == nullptr)
        throw cRuntimeError(this, "Cannot generate an MPTCP DATA_ACK before the meta receive state is initialized");

    return state->rcv_nxt;
}

bool MpTcpConnection::canSchedulePartialSegment(uint32_t bytes) const
{
    if (getPendingRecoveryBytes() > 0)
        return bytes > 0 && bytes == getPendingRecoveryBytes();

    return bytes > 0 && state != nullptr && sendQueue != nullptr && state->send_fin &&
            state->snd_max + bytes == sendQueue->getBufferEndSeq();
}

Packet *MpTcpConnection::takeScheduledData(uint32_t bytes, uint32_t& dsnStart)
{
    if (state == nullptr || sendQueue == nullptr)
        throw cRuntimeError(this, "Cannot assign MPTCP payload before the meta send queue is initialized");

    const uint32_t recoveryBytes = getPendingRecoveryBytes();
    dsnStart = recoveryBytes > 0 ? recoveryDsn : state->snd_nxt;
    std::unique_ptr<Packet> packet(createDataPacket(dsnStart, bytes));
    if (!packet || (recoveryBytes > 0 && bytes > recoveryBytes))
        throw cRuntimeError(this, "Cannot assign %u MPTCP payload bytes at DSN %u from queue [%u, %u) (pending recovery: %u bytes)",
                bytes, dsnStart, sendQueue->getBufferStartSeq(), sendQueue->getBufferEndSeq(), recoveryBytes);

    // Commit the DSN cursor only after copying the retained payload succeeds.
    sendSegment(bytes);
    return packet.release();
}

Packet *MpTcpConnection::createDataPacket(uint32_t dsnStart, uint32_t bytes) const
{
    if (sendQueue == nullptr || bytes == 0)
        return nullptr;

    if (seqLess(dsnStart, sendQueue->getBufferStartSeq()))
        return nullptr;

    if (sendQueue->getBytesAvailable(dsnStart) < bytes)
        return nullptr;

    return sendQueue->createSegmentWithBytes(dsnStart, bytes);
}

SubflowConnection *MpTcpConnection::findSubflowForDsn(uint32_t dsn) const
{
    for (SubflowConnection *subflow : m_subflows) {
        if (subflow != nullptr && subflow->getOutstandingDsnBytes(dsn) > 0)
            return subflow;
    }

    return nullptr;
}

bool MpTcpConnection::checkSubflowStale(SubflowConnection *subflow)
{
    if (subflow == nullptr || !subflow->isTransportActiveForScheduler() ||
            !subflow->hasPendingTcpDataForStaleCheck())
        return false;

    subflow->updateSchedulerStaleCount();
    if (subflow->isSchedulerStale() ||
            subflow->getSchedulerStaleCount() <= DEFAULT_MPTCP_STALE_LOSS_COUNT)
        return false;

    const uint8_t activeMaxLossCount =
            std::max<uint8_t>(DEFAULT_MPTCP_STALE_LOSS_COUNT - 1, 1);
    for (SubflowConnection *alternative : m_subflows) {
        if (alternative == nullptr || alternative == subflow)
            continue;

        if (alternative->isActiveForDefaultScheduler() &&
                alternative->getSchedulerStaleCount() < activeMaxLossCount)
        {
            subflow->markSchedulerStale();
            requeueOutstandingData();
            return true;
        }
    }

    return false;
}

SubflowConnection *MpTcpConnection::dispatchPendingMetaRetransmission(SubflowConnection *requester, uint32_t bytes)
{
    Enter_Method_Silent("dispatchPendingMetaRetransmission");

    if (!metaRetransmissionPending || state == nullptr || sendQueue == nullptr || bytes == 0 ||
            teardownInProgress || issuingSubflowClose || fsm.getState() == TCP_S_CLOSED)
        return nullptr;

    const uint32_t dsn = seqLess(pendingMetaRetransmitDsn, state->snd_una) ?
            state->snd_una : pendingMetaRetransmitDsn;
    if (seqGE(dsn, state->snd_max)) {
        metaRetransmissionPending = false;
        return nullptr;
    }

    pendingMetaRetransmitDsn = dsn;
    SubflowConnection *source = findSubflowForDsn(dsn);
    uint32_t retransmitLimit = sendQueue->getBytesAvailable(dsn);
    if (source != nullptr) {
        const uint32_t mappedBytes = source->getOutstandingDsnBytes(dsn);
        retransmitLimit = std::min(retransmitLimit, mappedBytes);
    }
    if (retransmitLimit == 0)
        return nullptr;

    // Select an idle transport first. The complete DSN range can exceed its
    // write limit; only the bounded fragment below needs to fit.
    const uint32_t outstandingBytes = state->snd_max - dsn;
    const uint32_t selectionBytes = packetScheduler->usesCwndBoundedScheduling() ?
            std::min({bytes, retransmitLimit, outstandingBytes}) : bytes;
    SubflowConnection *target = packetScheduler->selectRetransmissionSubflow(source, selectionBytes);
    if (target == nullptr)
        return nullptr;

    // Linux retransmits a complete MPTCP data fragment through an idle
    // subflow. Model one such fragment with the scheduler's 64 KiB burst,
    // rather than repairing one MSS or filling the entire socket write queue.
    const uint32_t queuedBytes = target->getSchedulerQueuedBytes();
    const uint32_t writeLimit = target->getDefaultSchedulerWriteLimit();
    uint32_t writeSpace = queuedBytes < writeLimit ? writeLimit - queuedBytes : 0;
    if (packetScheduler->usesCwndBoundedScheduling())
        writeSpace = std::min(writeSpace, packetScheduler->getBoundedAssignmentSpace(target, selectionBytes));
    uint32_t retransmittedBytes = std::min({
            retransmitLimit, outstandingBytes, writeSpace,
            MpTcpPacketScheduler::DEFAULT_SEND_BURST_SIZE});
    if (packetScheduler->usesCwndBoundedScheduling() &&
            retransmittedBytes < std::min(retransmitLimit, outstandingBytes))
        retransmittedBytes -= retransmittedBytes % selectionBytes;
    if (retransmittedBytes == 0 ||
            !target->enqueueRetransmissionData(dsn, retransmittedBytes, true))
        return nullptr;

    metaRetransmissionPending = false;
    pendingMetaRetransmitDsn = dsn + retransmittedBytes;
    metaReinjectedBytes += retransmittedBytes;
    metaReinjections++;
    emit(metaReinjectedBytesSignal, metaReinjectedBytes);
    emit(metaReinjectionsSignal, metaReinjections);

    EV_INFO << "MPTCP meta retransmitted " << retransmittedBytes
            << " bytes starting at DSN " << dsn << " on subflow "
            << target->getSocketId() << "\n";

    if (target != requester)
        target->invokeSendCommand();
    return target;
}

simtime_t MpTcpConnection::getMetaRexmitDelay() const
{
    simtime_t delay = SIMTIME_ZERO;
    for (SubflowConnection *subflow : m_subflows) {
        if (subflow == nullptr || subflow->getSchedulerStaleCount() != 0)
            continue;

        const simtime_t subflowRto = subflow->getSchedulingRto();
        if (subflowRto > delay)
            delay = subflowRto;
    }
    // Upstream uses rto_min only when no eligible TCP timer is pending, not
    // as a floor on an already-running timer's remaining time.
    return delay > SIMTIME_ZERO ? delay : SimTime(200, SIMTIME_MS);
}

void MpTcpConnection::armMetaRexmitTimer(bool restart)
{
    if (metaRexmitTimer == nullptr || state == nullptr || seqGE(state->snd_una, state->snd_max)) {
        cancelMetaRexmitTimer();
        return;
    }

    if (metaRexmitTimer->isScheduled()) {
        if (!restart)
            return;
        cancelEvent(metaRexmitTimer);
    }

    scheduleAfter(getMetaRexmitDelay(), metaRexmitTimer);
}

void MpTcpConnection::cancelMetaRexmitTimer()
{
    if (metaRexmitTimer != nullptr && metaRexmitTimer->isScheduled())
        cancelEvent(metaRexmitTimer);
}

void MpTcpConnection::scheduleMetaRemoval()
{
    if (!teardownInProgress && metaRemovalTimer != nullptr && !metaRemovalTimer->isScheduled())
        scheduleAt(simTime(), metaRemovalTimer);
}

void MpTcpConnection::processMetaRexmitTimer()
{
    if (state == nullptr || seqGE(state->snd_una, state->snd_max)) {
        metaRetransmissionPending = false;
        return;
    }

    // Current Linux checks staleness once per meta retransmission period,
    // independently of whether get_retrans() finds an idle subflow.
    for (SubflowConnection *subflow : m_subflows)
        checkSubflowStale(subflow);

    if (getPendingRecoveryBytes() > 0)
        packetScheduler->pushPendingData(state->snd_mss);

    pendingMetaRetransmitDsn = state->snd_una;
    // Upstream continues with the next fragment while another idle subflow
    // is available. Each successful dispatch makes its target non-idle.
    for (size_t i = 0; i < m_subflows.size() &&
            seqLess(pendingMetaRetransmitDsn, state->snd_max); ++i) {
        metaRetransmissionPending = true;
        if (dispatchPendingMetaRetransmission(nullptr, state->snd_mss) == nullptr) {
            metaRetransmissionPending = false;
            break;
        }
    }

    // __mptcp_retrans() also retries pending writes when no idle transport
    // was found. This includes failover data on busy but writable subflows.
    packetScheduler->pushPendingData(state->snd_mss);

    armMetaRexmitTimer(false);
}

void MpTcpConnection::retransmitOutstandingSubflowData(SubflowConnection *subflowConn)
{
    if (subflowConn == nullptr || state == nullptr || teardownInProgress)
        return;

    // The normal scheduler retains unfinished failover work when the other
    // subflows have no space. A one-shot scan of sent mappings lost both
    // those retries and DSNs assigned to TCP but not yet transmitted.
    requeueOutstandingData();
    packetScheduler->pushPendingData(state->snd_mss);
}

TcpEventCode MpTcpConnection::processSynInListen(Packet *tcpSegment, const Ptr<const TcpHeader>& tcpHeader, L3Address srcAddr, L3Address destAddr)
{
    //"
    //  Set RCV.NXT to SEG.SEQ+1, IRS is set to SEG.SEQ and any other
    //  control or text should be queued for processing later.  ISS
    //  should be selected and a SYN segment sent of the form:
    //
    //    <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>
    //
    //  SND.NXT is set to ISS+1 and SND.UNA to ISS.  The connection
    //  state should be changed to SYN-RECEIVED.
    //"
    state->rcv_nxt = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber() + 1;
    state->rcv_adv = state->rcv_nxt + state->rcv_wnd;

    emit(rcvAdvSignal, state->rcv_adv);

    state->irs = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber();
    receiveQueue->init(state->rcv_nxt); // FIXME may init twice...
    selectInitialSeqNum();

    // although not mentioned in RFC 793, seems like we have to pick up
    // initial snd_wnd from the segment here.
    updateWndInfo(tcpHeader, true);

    if (tcpHeader->getHeaderLength() > TCP_MIN_HEADER_LENGTH) // Header options present?
        readHeaderOptions(tcpHeader);

    state->ack_now = true;

    // ECN
    if (tcpHeader->getEceBit() == true && tcpHeader->getCwrBit() == true) {
        state->endPointIsWillingECN = true;
        EV << "ECN-setup SYN packet received\n";
    }
    setUpSynAck();

    //startSynRexmitTimer();

    if (!connEstabTimer->isScheduled())
        scheduleAfter(TCP_TIMEOUT_CONN_ESTAB, connEstabTimer);

    //"
    // Note that any other incoming control or data (combined with SYN)
    // will be processed in the SYN-RECEIVED state, but processing of SYN
    // and ACK should not be repeated.
    //"
    // We don't send text in SYN or SYN+ACK, but accept it. Otherwise
    // there isn't much left to do: RST, SYN, ACK, FIN got processed already,
    // so there's only URG and PSH left to handle.
    //
    if (B(tcpSegment->getByteLength()) > tcpHeader->getHeaderLength()) {
        updateRcvQueueVars();

        if (hasEnoughSpaceForSegmentInReceiveQueue(tcpSegment, tcpHeader)) { // enough freeRcvBuffer in rcvQueue for new segment?
            //receiveQueue->insertBytesFromSegment(tcpSegment, tcpHeader);
            if(tcpHeader->findTag<DataSequenceNumberTag>()){
                uint32_t dsn = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber();
                uint32_t payloadLength = tcpSegment->getByteLength() - B(tcpHeader->getHeaderLength()).get();
                receivedChunk(dsn, dsn + payloadLength);
            }
        }
        else { // not enough freeRcvBuffer in rcvQueue for new segment
            state->tcpRcvQueueDrops++; // update current number of tcp receive queue drops

            emit(tcpRcvQueueDropsSignal, state->tcpRcvQueueDrops);

            EV_WARN << "RcvQueueBuffer has run out, dropping segment\n";
            return TCP_E_IGNORE;
        }
    }

    if (tcpHeader->getUrgBit() || tcpHeader->getPshBit())
        EV_DETAIL << "Ignoring URG and PSH bits in SYN\n"; // TODO

    return TCP_E_RCV_SYN; // this will take us to SYN_RCVD
}

TcpEventCode MpTcpConnection::processSegment1stThru8th(Packet *tcpSegment, const Ptr<const TcpHeader>& tcpHeader)
{

    // Delegates additional processing of ECN to the algorithm
    tcpAlgorithm->processEcnInEstablished();

    //
    // RFC 793: first check sequence number
    //

    bool acceptable = true;

    if (tcpHeader->getHeaderLength() > TCP_MIN_HEADER_LENGTH) { // Header options present? TCP_HEADER_OCTETS = 20
        // PAWS
        if (state->ts_enabled) {
            uint32_t tsval = getTSval(tcpHeader);
            if (tsval != 0 && seqLess(tsval, state->ts_recent) &&
                (simTime() - state->time_last_data_sent) > PAWS_IDLE_TIME_THRESH) // PAWS_IDLE_TIME_THRESH = 24 days
            {
                EV_DETAIL << "PAWS: Segment is not acceptable, TSval=" << tsval << " in "
                          << stateName(fsm.getState()) << " state received: dropping segment\n";
                acceptable = false;
            }
        }

        readHeaderOptions(tcpHeader);
    }

    if (acceptable)
        acceptable = isSegmentAcceptable(tcpSegment, tcpHeader);

    int payloadLength = tcpSegment->getByteLength() - B(tcpHeader->getHeaderLength()).get();

    if (!acceptable) {
        //"
        // If an incoming segment is not acceptable, an acknowledgment
        // should be sent in reply (unless the RST bit is set, if so drop
        // the segment and return):
        //
        //  <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
        //"
        if (tcpHeader->getRstBit()) {
            EV_DETAIL << "RST with unacceptable seqNum: dropping\n";
        }
        else {
            if (tcpHeader->getSynBit()) {
                EV_DETAIL << "SYN with unacceptable seqNum in " << stateName(fsm.getState()) << " state received (SYN duplicat?)\n";
            }
            else if (payloadLength > 0 && state->sack_enabled && seqLess((tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber() + payloadLength), state->rcv_nxt)) {
                state->start_seqno = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber();
                state->end_seqno = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber() + payloadLength;
                state->snd_dsack = true;
                EV_DETAIL << "SND_D-SACK SET (dupseg rcvd)\n";
            }

            EV_DETAIL << "Segment seqNum not acceptable, sending ACK with current receive seq\n";
            // RFC 2018, page 4:
            // "The receiver SHOULD send an ACK for every valid segment that arrives
            // containing new data, and each of these "duplicate" ACKs SHOULD bear a
            // SACK option."
            //
            // The received segment is not "valid" therefore the ACK will not bear a SACK option, if snd_dsack (D-SACK) is not set.
            //sendAck();
        }

        state->rcv_naseg++;

        emit(rcvNASegSignal, state->rcv_naseg);

        return TCP_E_IGNORE;
    }

    // ECN
    if (tcpHeader->getCwrBit() == true) {
        EV_INFO << "Received CWR... Leaving ecnEcho State\n";
        state->ecnEchoState = false;
    }

    //
    // RFC 793: second check the RST bit,
    //
    if (tcpHeader->getRstBit()) {
        // Note: if we come from LISTEN, processSegmentInListen() has already handled RST.
        switch (fsm.getState()) {
            case TCP_S_SYN_RCVD:
                //"
                // If this connection was initiated with a passive OPEN (i.e.,
                // came from the LISTEN state), then return this connection to
                // LISTEN state and return.  The user need not be informed.  If
                // this connection was initiated with an active OPEN (i.e., came
                // from SYN-SENT state) then the connection was refused, signal
                // the user "connection refused".  In either case, all segments
                // on the retransmission queue should be removed.  And in the
                // active OPEN case, enter the CLOSED state and delete the TCB,
                // and return.
                //"
                return processRstInSynReceived(tcpHeader);

            case TCP_S_ESTABLISHED:
            case TCP_S_FIN_WAIT_1:
            case TCP_S_FIN_WAIT_2:
            case TCP_S_CLOSE_WAIT:
                //"
                // If the RST bit is set then, any outstanding RECEIVEs and SEND
                // should receive "reset" responses.  All segment queues should be
                // flushed.  Users should also receive an unsolicited general
                // "connection reset" signal.
                //
                // Enter the CLOSED state, delete the TCB, and return.
                //"
                EV_DETAIL << "RST: performing connection reset, closing connection\n";
                sendIndicationToApp(TCP_I_CONNECTION_RESET);
                return TCP_E_RCV_RST; // this will trigger state transition

            case TCP_S_CLOSING:
            case TCP_S_LAST_ACK:
            case TCP_S_TIME_WAIT:
                //"
                // enter the CLOSED state, delete the TCB, and return.
                //"
                EV_DETAIL << "RST: closing connection\n";
                return TCP_E_RCV_RST; // this will trigger state transition

            default:
                ASSERT(0);
                break;
        }
    }

    // RFC 793: third check security and precedence
    // This step is ignored.

    //
    // RFC 793: fourth, check the SYN bit,
    //
    if (tcpHeader->getSynBit()
            && !(fsm.getState() == TCP_S_SYN_RCVD && tcpHeader->getAckBit())) {
        //"
        // If the SYN is in the window it is an error, send a reset, any
        // outstanding RECEIVEs and SEND should receive "reset" responses,
        // all segment queues should be flushed, the user should also
        // receive an unsolicited general "connection reset" signal, enter
        // the CLOSED state, delete the TCB, and return.
        //
        // If the SYN is not in the window this step would not be reached
        // and an ack would have been sent in the first step (sequence
        // number check).
        //"
        // Zoltan Bojthe: but accept SYN+ACK in SYN_RCVD state for simultaneous open

        ASSERT(isSegmentAcceptable(tcpSegment, tcpHeader)); // assert SYN is in the window
        EV_DETAIL << "SYN is in the window: performing connection reset, closing connection\n";
        sendIndicationToApp(TCP_I_CONNECTION_RESET);
        return TCP_E_RCV_UNEXP_SYN;
    }

    //
    // RFC 793: fifth check the ACK field,
    //
    if (!tcpHeader->getAckBit()) {
        // if the ACK bit is off drop the segment and return
        EV_INFO << "ACK not set, dropping segment\n";
        return TCP_E_IGNORE;
    }

    uint32_t old_snd_una = state->snd_una;

    TcpEventCode event = TCP_E_IGNORE;

    if (fsm.getState() == TCP_S_SYN_RCVD) {
        //"
        // If SND.UNA =< SEG.ACK =< SND.NXT then enter ESTABLISHED state
        // and continue processing.
        //
        // If the segment acknowledgment is not acceptable, form a
        // reset segment,
        //
        //  <SEQ=SEG.ACK><CTL=RST>
        //
        // and send it.
        //"

//        std::cout << "\n MPCONNECTION DSN: " << tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber() << endl;
//        if (!seqLE(state->snd_una, tcpHeader->getAckNo()) || !seqLE(tcpHeader->getAckNo(), state->snd_nxt)) {
//            sendRst(tcpHeader->getAckNo());
//            return TCP_E_IGNORE;
//        }

        // notify tcpAlgorithm and app layer
        tcpAlgorithm->established(false);

        if (isToBeAccepted())
            sendAvailableIndicationToApp();
        else
            sendEstabIndicationToApp();

        // This will trigger transition to ESTABLISHED. Timers and notifying
        // app will be taken care of in stateEntered().
        event = TCP_E_RCV_ACK;
    }

    uint32_t old_snd_nxt = state->snd_nxt; // later we'll need to see if snd_nxt changed
    // Note: If one of the last data segments is lost while already in LAST-ACK state (e.g. if using TCPEchoApps)
    // TCP must be able to process acceptable acknowledgments, however please note RFC 793, page 73:
    // "LAST-ACK STATE
    //    The only thing that can arrive in this state is an
    //    acknowledgment of our FIN.  If our FIN is now acknowledged,
    //    delete the TCB, enter the CLOSED state, and return."
    if (fsm.getState() == TCP_S_SYN_RCVD || fsm.getState() == TCP_S_ESTABLISHED ||
        fsm.getState() == TCP_S_FIN_WAIT_1 || fsm.getState() == TCP_S_FIN_WAIT_2 ||
        fsm.getState() == TCP_S_CLOSE_WAIT || fsm.getState() == TCP_S_CLOSING ||
        fsm.getState() == TCP_S_LAST_ACK)
    {
        //
        // ESTABLISHED processing:
        //"
        //  If SND.UNA < SEG.ACK =< SND.NXT then, set SND.UNA <- SEG.ACK.
        //  Any segments on the retransmission queue which are thereby
        //  entirely acknowledged are removed.  Users should receive
        //  positive acknowledgments for buffers which have been SENT and
        //  fully acknowledged (i.e., SEND buffer should be returned with
        //  "ok" response).  If the ACK is a duplicate
        //  (SEG.ACK < SND.UNA), it can be ignored.  If the ACK acks
        //  something not yet sent (SEG.ACK > SND.NXT) then send an ACK,
        //  drop the segment, and return.
        //
        //  If SND.UNA < SEG.ACK =< SND.NXT, the send window should be
        //  updated.  If (SND.WL1 < SEG.SEQ or (SND.WL1 = SEG.SEQ and
        //  SND.WL2 =< SEG.ACK)), set SND.WND <- SEG.WND, set
        //  SND.WL1 <- SEG.SEQ, and set SND.WL2 <- SEG.ACK.
        //
        //  Note that SND.WND is an offset from SND.UNA, that SND.WL1
        //  records the sequence number of the last segment used to update
        //  SND.WND, and that SND.WL2 records the acknowledgment number of
        //  the last segment used to update SND.WND.  The check here
        //  prevents using old segments to update the window.
        //"
        bool ok = processAckInEstabEtc(tcpSegment, tcpHeader);

        if (!ok)
            return TCP_E_IGNORE; // if acks something not yet sent, drop it
    }

    if ((fsm.getState() == TCP_S_FIN_WAIT_1 && state->fin_ack_rcvd)) {
        //"
        // FIN-WAIT-1 STATE
        //   In addition to the processing for the ESTABLISHED state, if
        //   our FIN is now acknowledged then enter FIN-WAIT-2 and continue
        //   processing in that state.
        //"
        event = TCP_E_RCV_ACK; // will trigger transition to FIN-WAIT-2
    }

    if (fsm.getState() == TCP_S_FIN_WAIT_2) {
        //"
        // FIN-WAIT-2 STATE
        //  In addition to the processing for the ESTABLISHED state, if
        //  the retransmission queue is empty, the user's CLOSE can be
        //  acknowledged ("ok") but do not delete the TCB.
        //"
        // nothing to do here (in our model, used commands don't need to be
        // acknowledged)
    }

    if (fsm.getState() == TCP_S_CLOSING) {
        //"
        // In addition to the processing for the ESTABLISHED state, if
        // the ACK acknowledges our FIN then enter the TIME-WAIT state,
        // otherwise ignore the segment.
        //"
        if (state->fin_ack_rcvd) {
            EV_INFO << "Our FIN acked -- can go to TIME_WAIT now\n";
            event = TCP_E_RCV_ACK; // will trigger transition to TIME-WAIT
            scheduleAfter(2 * tcpMain->getMsl(), the2MSLTimer); // start timer

            // we're entering TIME_WAIT, so we can signal CLOSED the user
            // (the only thing left to do is wait until the 2MSL timer expires)
        }
    }

    if (fsm.getState() == TCP_S_LAST_ACK) {
        //"
        // The only thing that can arrive in this state is an
        // acknowledgment of our FIN.  If our FIN is now acknowledged,
        // delete the TCB, enter the CLOSED state, and return.
        //"
        if (state->send_fin && tcpHeader->getAckNo() == state->snd_fin_seq + 1) {
            EV_INFO << "Last ACK arrived\n";
            return TCP_E_RCV_ACK; // will trigger transition to CLOSED
        }
    }

    if (fsm.getState() == TCP_S_TIME_WAIT) {
        //"
        // The only thing that can arrive in this state is a
        // retransmission of the remote FIN.  Acknowledge it, and restart
        // the 2 MSL timeout.
        //"
        // And we are staying in the TIME_WAIT state.
        //
        sendAck();
        rescheduleAfter(2 * tcpMain->getMsl(), the2MSLTimer);
    }

    //
    // RFC 793: sixth, check the URG bit,
    //
    if (tcpHeader->getUrgBit() && (fsm.getState() == TCP_S_ESTABLISHED ||
                                   fsm.getState() == TCP_S_FIN_WAIT_1 || fsm.getState() == TCP_S_FIN_WAIT_2))
    {
        //"
        // If the URG bit is set, RCV.UP <- max(RCV.UP,SEG.UP), and signal
        // the user that the remote side has urgent data if the urgent
        // pointer (RCV.UP) is in advance of the data consumed.  If the
        // user has already been signaled (or is still in the "urgent
        // mode") for this continuous sequence of urgent data, do not
        // signal the user again.
        //"

        // TODO URG currently not supported
    }

    //
    // RFC 793: seventh, process the segment text,
    //
    uint32_t old_rcv_nxt = state->rcv_nxt; // if rcv_nxt changes, we need to send/schedule an ACK

    if (fsm.getState() == TCP_S_SYN_RCVD || fsm.getState() == TCP_S_ESTABLISHED ||
        fsm.getState() == TCP_S_FIN_WAIT_1 || fsm.getState() == TCP_S_FIN_WAIT_2)
    {
        //"
        // Once in the ESTABLISHED state, it is possible to deliver segment
        // text to user RECEIVE buffers.  Text from segments can be moved
        // into buffers until either the buffer is full or the segment is
        // empty.  If the segment empties and carries an PUSH flag, then
        // the user is informed, when the buffer is returned, that a PUSH
        // has been received.
        //
        // When the TCP takes responsibility for delivering the data to the
        // user it must also acknowledge the receipt of the data.
        //
        // Once the TCP takes responsibility for the data it advances
        // RCV.NXT over the data accepted, and adjusts RCV.WND as
        // appropriate to the current buffer availability.  The total of
        // RCV.NXT and RCV.WND should not be reduced.
        //
        // Please note the window management suggestions in section 3.7.
        //
        // Send an acknowledgment of the form:
        //
        //   <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
        //
        // This acknowledgment should be piggybacked on a segment being
        // transmitted if possible without incurring undue delay.
        //"

        if (payloadLength > 0) {
            // check for full sized segment
            if ((uint32_t)payloadLength == state->snd_mss || (uint32_t)payloadLength + B(tcpHeader->getHeaderLength() - TCP_MIN_HEADER_LENGTH).get() == state->snd_mss)
                state->full_sized_segment_counter++;

            // check for persist probe
            if (payloadLength == 1)
                state->ack_now = true; // TODO how to check if it is really a persist probe?

            updateRcvQueueVars();

            if (hasEnoughSpaceForSegmentInReceiveQueue(tcpSegment, tcpHeader)) { // enough freeRcvBuffer in rcvQueue for new segment?
                EV_DETAIL << "Processing segment text in a data transfer state\n";

                // insert into receive buffers. If this segment is contiguous with
                // previously received ones (seqNo == rcv_nxt), rcv_nxt can be increased;
                // otherwise it stays the same but the data must be cached nevertheless
                // (to avoid "Failure to retain above-sequence data" problem, RFC 2525
                // section 2.5).

                uint32_t old_usedRcvBuffer = state->usedRcvBuffer;

                uint32_t dsn = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber();
                uint32_t payloadLength = tcpSegment->getByteLength() - B(tcpHeader->getHeaderLength()).get();
                receivedChunk(dsn, dsn + payloadLength);

                if (seqGreater(state->snd_una, old_snd_una)) {
                    // notify
                    tcpAlgorithm->receivedDataAck(old_snd_una);

                    // in the receivedDataAck we need the old value
                    state->dupacks = 0;

                    emit(dupAcksSignal, state->dupacks);
                }

                // out-of-order segment?
                if (old_rcv_nxt == state->rcv_nxt) {
                    state->rcv_oooseg++;

                    emit(rcvOooSegSignal, state->rcv_oooseg);

                    // RFC 2018, page 4:
                    // "The receiver SHOULD send an ACK for every valid segment that arrives
                    // containing new data, and each of these "duplicate" ACKs SHOULD bear a
                    // SACK option."
                    if (state->sack_enabled) {
                        // store start and end sequence numbers of current oooseg in state variables
                        state->start_seqno = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber();
                        state->end_seqno = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber() + payloadLength;

                        if (old_usedRcvBuffer == receiveQueue->getAmountOfBufferedBytes()) { // D-SACK
                            state->snd_dsack = true;
                            EV_DETAIL << "SND_D-SACK SET (old_rcv_nxt == rcv_nxt duplicated oooseg rcvd)\n";
                        }
                        else { // SACK
                            state->snd_sack = true;
                            EV_DETAIL << "SND_SACK SET (old_rcv_nxt == rcv_nxt oooseg rcvd)\n";
                        }
                    }

                    tcpAlgorithm->receivedOutOfOrderSegment();
                }
                else {
                    // forward data to app
                    //
                    // FIXME observe PSH bit
                    //
                    // FIXME we should implement socket READ command, and pass up only
                    // as many bytes as requested. rcv_wnd should be decreased
                    // accordingly!
                    //
                    if (!isToBeAccepted()){
                        sendAvailableDataToApp();
                    }
                    // if this segment "filled the gap" until the previously arrived segment
                    // that carried a FIN (i.e.rcv_nxt == rcv_fin_seq), we have to advance
                    // rcv_nxt over the FIN.
                    if (state->fin_rcvd && state->rcv_nxt == state->rcv_fin_seq) {
                        state->ack_now = true; // although not mentioned in [Stevens, W.R.: TCP/IP Illustrated, Volume 2, page 861] seems like we have to set ack_now
                        EV_DETAIL << "All segments arrived up to the FIN segment, advancing rcv_nxt over the FIN\n";
                        state->rcv_nxt = state->rcv_fin_seq + 1;
                        // state transitions will be done in the state machine, here we just set
                        // the proper event code (TCP_E_RCV_FIN or TCP_E_RCV_FIN_ACK)
                        event = TCP_E_RCV_FIN;

                        switch (fsm.getState()) {
                            case TCP_S_FIN_WAIT_1:
                                if (state->fin_ack_rcvd) {
                                    event = TCP_E_RCV_FIN_ACK;
                                    // start the time-wait timer, turn off the other timers
                                    cancelEvent(finWait2Timer);
                                    scheduleAfter(2 * tcpMain->getMsl(), the2MSLTimer);

                                    // we're entering TIME_WAIT, so we can signal CLOSED the user
                                    // (the only thing left to do is wait until the 2MSL timer expires)
                                }
                                break;

                            case TCP_S_FIN_WAIT_2:
                                // Start the time-wait timer, turn off the other timers.
                                cancelEvent(finWait2Timer);
                                scheduleAfter(2 * tcpMain->getMsl(), the2MSLTimer);

                                // we're entering TIME_WAIT, so we can signal CLOSED the user
                                // (the only thing left to do is wait until the 2MSL timer expires)
                                break;

                            case TCP_S_TIME_WAIT:
                                // Restart the 2 MSL time-wait timeout.
                                rescheduleAfter(2 * tcpMain->getMsl(), the2MSLTimer);
                                break;

                            default:
                                break;
                        }
                    }
                }
            }
            else { // not enough freeRcvBuffer in rcvQueue for new segment
                state->tcpRcvQueueDrops++; // update current number of tcp receive queue drops

                emit(tcpRcvQueueDropsSignal, state->tcpRcvQueueDrops);

                // if the ACK bit is off drop the segment and return
                EV_WARN << "RcvQueueBuffer has run out, dropping segment\n";
                return TCP_E_IGNORE;
            }
        }
    }

    //
    // RFC 793: eighth, check the FIN bit,
    //
    if (tcpHeader->getFinBit()) {
        state->ack_now = true;

        //"
        // If the FIN bit is set, signal the user "connection closing" and
        // return any pending RECEIVEs with same message, advance RCV.NXT
        // over the FIN, and send an acknowledgment for the FIN.  Note that
        // FIN implies PUSH for any segment text not yet delivered to the
        // user.
        //"

        // Note: seems like RFC 793 is not entirely correct here: if the
        // segment is "above sequence" (ie. RCV.NXT < SEG.SEQ), we cannot
        // advance RCV.NXT over the FIN. Instead we remember this sequence
        // number and do it later.
        uint32_t fin_seq = (uint32_t)tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber() + (uint32_t)payloadLength;

        if (state->rcv_nxt == fin_seq) {
            // advance rcv_nxt over FIN now
            EV_INFO << "FIN arrived, advancing rcv_nxt over the FIN\n";
            state->rcv_nxt++;
            // state transitions will be done in the state machine, here we just set
            // the proper event code (TCP_E_RCV_FIN or TCP_E_RCV_FIN_ACK)
            event = TCP_E_RCV_FIN;

            switch (fsm.getState()) {
                case TCP_S_FIN_WAIT_1:
                    if (state->fin_ack_rcvd) {
                        event = TCP_E_RCV_FIN_ACK;
                        // start the time-wait timer, turn off the other timers
                        cancelEvent(finWait2Timer);
                        scheduleAfter(2 * tcpMain->getMsl(), the2MSLTimer);

                        // we're entering TIME_WAIT, so we can signal CLOSED the user
                        // (the only thing left to do is wait until the 2MSL timer expires)
                    }
                    break;

                case TCP_S_FIN_WAIT_2:
                    // Start the time-wait timer, turn off the other timers.
                    cancelEvent(finWait2Timer);
                    scheduleAfter(2 * tcpMain->getMsl(), the2MSLTimer);

                    // we're entering TIME_WAIT, so we can signal CLOSED the user
                    // (the only thing left to do is wait until the 2MSL timer expires)
                    break;

                case TCP_S_TIME_WAIT:
                    // Restart the 2 MSL time-wait timeout.
                    rescheduleAfter(2 * tcpMain->getMsl(), the2MSLTimer);
                    break;

                default:
                    break;
            }
        }
        else {
            // we'll have to do it later (when an arriving segment "fills the gap")
            EV_DETAIL << "FIN segment above sequence, storing sequence number of FIN\n";
            state->fin_rcvd = true;
            state->rcv_fin_seq = fin_seq;
        }

        // TODO do PUSH stuff
    }

    if (old_rcv_nxt != state->rcv_nxt) {
        // if rcv_nxt changed, either because we received segment text or we
        // received a FIN that needs to be acked (or both), we need to send or
        // schedule an ACK.
        if (state->sack_enabled) {
            if (receiveQueue->getQueueLength() != 0) {
                // RFC 2018, page 4:
                // "If sent at all, SACK options SHOULD be included in all ACKs which do
                // not ACK the highest sequence number in the data receiver's queue."
                ;
                state->end_seqno = tcpHeader->getTag<DataSequenceNumberTag>()->getDataSequenceNumber() + payloadLength;
                state->snd_sack = true;
                EV_DETAIL << "SND_SACK SET (rcv_nxt changed, but receiveQ is not empty)\n";
                state->ack_now = true; // although not mentioned in [Stevens, W.R.: TCP/IP Illustrated, Volume 2, page 861] seems like we have to set ack_now
            }
        }

        // tcpAlgorithm decides when and how to do ACKs
        //tcpAlgorithm->receiveSeqChanged();
    }

    if ((fsm.getState() == TCP_S_ESTABLISHED || fsm.getState() == TCP_S_SYN_RCVD) &&
        state->send_fin && state->snd_nxt == state->snd_fin_seq + 1)
    {
        // if the user issued the CLOSE command a long time ago and we've just
        // managed to send off FIN, we simulate a CLOSE command now (we had to
        // defer it at that time because we still had data in the send queue.)
        // This CLOSE will take us into the FIN_WAIT_1 state.
        EV_DETAIL << "Now we can do the CLOSE which was deferred a while ago\n";
        event = TCP_E_CLOSE;
    }

    if (fsm.getState() == TCP_S_CLOSE_WAIT && state->send_fin &&
        state->snd_nxt == state->snd_fin_seq + 1 && old_snd_nxt != state->snd_nxt)
    {
        // if we're in CLOSE_WAIT and we just got to sent our long-pending FIN,
        // we simulate a CLOSE command now (we had to defer it at that time because
        // we still had data in the send queue.) This CLOSE will take us into the
        // LAST_ACK state.
        EV_DETAIL << "Now we can do the CLOSE which was deferred a while ago\n";
        event = TCP_E_CLOSE;
    }

    return event;
}

//EDIT SO else if (seqLE(tcpHeader->getAckNo(), state->snd_max)) { is TRUE and sendQUeue stuff is discarded
bool MpTcpConnection::processAckInEstabEtc(Packet *tcpSegment, const Ptr<const TcpHeader>& tcpHeader)
{
    EV_DETAIL << "Processing ACK in a data transfer state\n";

    int payloadLength = tcpSegment->getByteLength() - B(tcpHeader->getHeaderLength()).get();

    // ECN
    TcpStateVariables *state = getState();
    if (state && state->ect) {
        if (tcpHeader->getEceBit() == true)
            EV_INFO << "Received packet with ECE\n";

        state->gotEce = tcpHeader->getEceBit();
    }

    //
    //"
    //  If SND.UNA < SEG.ACK =< SND.NXT then, set SND.UNA <- SEG.ACK.
    //  Any segments on the retransmission queue which are thereby
    //  entirely acknowledged are removed.  Users should receive
    //  positive acknowledgments for buffers which have been SENT and
    //  fully acknowledged (i.e., SEND buffer should be returned with
    //  "ok" response).  If the ACK is a duplicate
    //  (SEG.ACK < SND.UNA), it can be ignored.  If the ACK acks
    //  something not yet sent (SEG.ACK > SND.NXT) then send an ACK,
    //  drop the segment, and return.
    //
    //  If SND.UNA < SEG.ACK =< SND.NXT, the send window should be
    //  updated.  If (SND.WL1 < SEG.SEQ or (SND.WL1 = SEG.SEQ and
    //  SND.WL2 =< SEG.ACK)), set SND.WND <- SEG.WND, set
    //  SND.WL1 <- SEG.SEQ, and set SND.WL2 <- SEG.ACK.
    //
    //  Note that SND.WND is an offset from SND.UNA, that SND.WL1
    //  records the sequence number of the last segment used to update
    //  SND.WND, and that SND.WL2 records the acknowledgment number of
    //  the last segment used to update SND.WND.  The check here
    //  prevents using old segments to update the window.
    //"
    // Note: should use SND.MAX instead of SND.NXT in above checks
    //
    const auto& dataAckTag = tcpHeader->findTag<DataAckTag>();
    if (dataAckTag == nullptr)
        return true;

    const uint32_t dsnAckNo = dataAckTag->getDataAck();
    if (seqGE(state->snd_una, dsnAckNo)) {
        //
        // duplicate ACK? A received TCP segment is a duplicate ACK if all of
        // the following apply:
        //    (1) snd_una == ackNo
        //    (2) segment contains no data
        //    (3) there's unacked data (snd_una != snd_max)
        //
        // Note: ssfnet uses additional constraint "window is the same as last
        // received (not an update)" -- we don't do that because window updates
        // are ignored anyway if neither seqNo nor ackNo has changed.
        //
        if (state->snd_una == dsnAckNo && payloadLength == 0 && state->snd_una != state->snd_max) {
            state->dupacks++;

            emit(dupAcksSignal, state->dupacks);

            // we need to update send window even if the ACK is a dupACK, because rcv win
            // could have been changed if faulty data receiver is not respecting the "do not shrink window" rule
            updateWndInfo(tcpHeader);

            tcpAlgorithm->receivedDuplicateAck();
        }
        else {
            // if doesn't qualify as duplicate ACK, just ignore it.
            if (payloadLength == 0) {
                if (state->snd_una != dsnAckNo)
                    EV_DETAIL << "Old ACK: ackNo < snd_una\n";
                else if (state->snd_una == state->snd_max)
                    EV_DETAIL << "ACK looks duplicate but we have currently no unacked data (snd_una == snd_max)\n";
            }

            // reset counter
            state->dupacks = 0;

            emit(dupAcksSignal, state->dupacks);
        }
    }
    else if (seqLE(dsnAckNo, state->snd_max)) {
        // ack in window.
        uint32_t old_snd_una = state->snd_una;
        state->snd_una = dsnAckNo;

        emit(unackedSignal, state->snd_max - state->snd_una);

        // after retransmitting a lost segment, we may get an ack well ahead of snd_nxt
        if (seqLess(state->snd_nxt, state->snd_una))
            state->snd_nxt = state->snd_una;

        // RFC 1323, page 36:
        // "If SND.UNA < SEG.ACK =< SND.NXT then, set SND.UNA <- SEG.ACK.
        // Also compute a new estimate of round-trip time.  If Snd.TS.OK
        // bit is on, use my.TSclock - SEG.TSecr; otherwise use the
        // elapsed time since the first segment in the retransmission
        // queue was sent.  Any segments on the retransmission queue
        // which are thereby entirely acknowledged."
        if (state->ts_enabled)
            tcpAlgorithm->rttMeasurementCompleteUsingTS(getTSecr(tcpHeader));
        // Note: If TS is disabled the RTT measurement is completed in TcpBaseAlg::receivedDataAck()

        uint32_t discardUpToSeq = state->snd_una;

        // our FIN acked?
        if (state->send_fin && dsnAckNo == state->snd_fin_seq + 1) {
            // set flag that our FIN has been acked
            EV_DETAIL << "ACK acks our FIN\n";
            state->fin_ack_rcvd = true;
            discardUpToSeq--; // the FIN sequence number is not real data
        }

        // acked data no longer needed in send queue
        sendQueue->discardUpTo(discardUpToSeq);
        enqueueData();
        // acked data no longer needed in rexmit queue
        if (state->sack_enabled)
            rexmitQueue->discardUpTo(discardUpToSeq);

        updateWndInfo(tcpHeader);

        // if segment contains data, wait until data has been forwarded to app before sending ACK,
        // otherwise we would use an old ACKNo
        if (payloadLength == 0 && fsm.getState() != TCP_S_SYN_RCVD) {
            // notify
            tcpAlgorithm->receivedDataAck(old_snd_una);

            // in the receivedDataAck we need the old value
            state->dupacks = 0;

            emit(dupAcksSignal, state->dupacks);
        }
    }
    else {
        ASSERT(seqGreater(dsnAckNo, state->snd_max)); // from if-ladder
        // send an ACK, drop the segment, and return.
        tcpAlgorithm->receivedAckForDataNotYetSent(dsnAckNo);
        state->dupacks = 0;

        emit(dupAcksSignal, state->dupacks);

        return false; // means "drop"
    }
    return true;
}

void MpTcpConnection::receivedChunk(uint32_t fromSeqNo, uint32_t toSeqNo)
{
    Enter_Method_Silent("receivedChunk");

    const uint32_t arrivedDsnStart = fromSeqNo;
    uint32_t old_rcv_nxt = state->rcv_nxt;
    uint32_t bytes = toSeqNo - fromSeqNo;

    const B expectedOffset = receiveQueue->getReorderBuffer().getExpectedOffset();
    const uint32_t expectedDsn = static_cast<uint32_t>(expectedOffset.get());
    if (seqLess(fromSeqNo, expectedDsn)) {
        const uint32_t duplicatePrefix = expectedDsn - fromSeqNo;
        if (duplicatePrefix >= bytes) {
            emit(holBlockedBytesSignal, receiveQueue->getAmountOfBufferedBytes());
            emit(metaExpectedDsnSignal, state->rcv_nxt);
            emit(metaArrivedDsnStartSignal, arrivedDsnStart);
            emit(metaDsnGapBytesSignal, 0);
            return;
        }

        fromSeqNo += duplicatePrefix;
        bytes -= duplicatePrefix;
    }

    if (bytes == 0)
        return;

    const auto& tcpHeader = makeShared<TcpHeader>();
    tcpHeader->setSequenceNo(fromSeqNo);

//    uint32_t old_snd_una = state->snd_una;
//    state->snd_una = toSeqNo;
//    if(seqGreater(state->snd_una, old_snd_una)){
//        sendQueue->discardUpTo(state->snd_una);
//        if (state->sack_enabled)
//            rexmitQueue->discardUpTo(state->snd_una);
//        enqueueData();
//    }

    uint32_t headerSize = tcpHeader->getHeaderLength().get();
    Packet *tcpSegment = new Packet("Tcp Packet");
    const auto& payload = makeShared<ByteCountChunk>(B(bytes+headerSize));
    tcpSegment->insertAtBack(payload);

    if (hasEnoughSpaceForSegmentInReceiveQueue(tcpSegment, tcpHeader)) { // enough freeRcvBuffer in rcvQueue for new segment?
        state->rcv_nxt = receiveQueue->insertBytesFromSegment(tcpSegment, tcpHeader); // TODO forward to app, etc.
        if(old_rcv_nxt != state->rcv_nxt){
            if (!isToBeAccepted()){
                sendAvailableDataToApp();
            }
        }
//        else{
//            std::cout << "\n MISMATCH old_rcv_nxt = " << old_rcv_nxt << " state->rcv_nxt << " << state->rcv_nxt << endl;
//        }
    }
    else {
        state->tcpRcvQueueDrops++;
        emit(tcpRcvQueueDropsSignal, state->tcpRcvQueueDrops);
        EV_WARN << "MPTCP meta receive window full: expected DSN " << state->rcv_nxt
                << ", arrived range [" << fromSeqNo << ", " << toSeqNo << ")"
                << ", buffered " << receiveQueue->getAmountOfBufferedBytes()
                << " of " << state->maxRcvBuffer << " bytes\n";
    }
    emit(holBlockedBytesSignal, receiveQueue->getAmountOfBufferedBytes());
    emit(metaExpectedDsnSignal, state->rcv_nxt);
    emit(metaArrivedDsnStartSignal, arrivedDsnStart);
    emit(metaDsnGapBytesSignal, seqGreater(arrivedDsnStart, state->rcv_nxt) ? arrivedDsnStart - state->rcv_nxt : 0);
    delete tcpSegment;
}

void MpTcpConnection::receivedUpTo(uint32_t toSeqNo)
{
    Enter_Method_Silent("receivedUpTo");

    uint32_t ackNo = toSeqNo;
    if (seqGE(state->snd_una, ackNo)) {
        //
        // duplicate ACK? A received TCP segment is a duplicate ACK if all of
        // the following apply:
        //    (1) snd_una == ackNo
        //    (2) segment contains no data
        //    (3) there's unacked data (snd_una != snd_max)
        //
        // Note: ssfnet uses additional constraint "window is the same as last
        // received (not an update)" -- we don't do that because window updates
        // are ignored anyway if neither seqNo nor ackNo has changed.
        //
        if (state->snd_una == ackNo && state->snd_una != state->snd_max) {
            state->dupacks++;

            emit(dupAcksSignal, state->dupacks);

            //tcpAlgorithm->receivedDuplicateAck();
        }
        else {
            // reset counter
            state->dupacks = 0;
            emit(dupAcksSignal, state->dupacks);
        }
    }
    else if (seqLE(ackNo, state->snd_max)) {
        // ack in window.
        uint32_t old_snd_una = state->snd_una;
        state->snd_una = ackNo;

        if (getPendingRecoveryBytes() > 0 && seqGreater(ackNo, recoveryDsn))
            recoveryDsn = seqLess(ackNo, recoveryEndDsn) ? ackNo : recoveryEndDsn;

        if (metaRetransmissionPending && seqGreater(ackNo, pendingMetaRetransmitDsn))
            metaRetransmissionPending = false;
        armMetaRexmitTimer(true);

        emit(unackedSignal, state->snd_max - state->snd_una);

        // after retransmitting a lost segment, we may get an ack well ahead of snd_nxt
        //if (seqLess(state->snd_nxt, state->snd_una))
        //    state->snd_nxt = state->snd_una;

        // RFC 1323, page 36:
        // "If SND.UNA < SEG.ACK =< SND.NXT then, set SND.UNA <- SEG.ACK.
        // Also compute a new estimate of round-trip time.  If Snd.TS.OK
        // bit is on, use my.TSclock - SEG.TSecr; otherwise use the
        // elapsed time since the first segment in the retransmission
        // queue was sent.  Any segments on the retransmission queue
        // which are thereby entirely acknowledged."
        //if (state->ts_enabled)
         //   tcpAlgorithm->rttMeasurementCompleteUsingTS(getTSecr(tcpHeader));
        // Note: If TS is disabled the RTT measurement is completed in TcpBaseAlg::receivedDataAck()

        uint32_t discardUpToSeq = state->snd_una;

        // our FIN acked?
        if (state->send_fin && ackNo == state->snd_fin_seq + 1) {
            // set flag that our FIN has been acked
            EV_DETAIL << "ACK acks our FIN\n";
            state->fin_ack_rcvd = true;
            discardUpToSeq--; // the FIN sequence number is not real data
        }

        // acked data no longer needed in send queue
        sendQueue->discardUpTo(discardUpToSeq);
        enqueueData();
        // acked data no longer needed in rexmit queue
        if (state->sack_enabled)
            rexmitQueue->discardUpTo(discardUpToSeq);

        // if segment contains data, wait until data has been forwarded to app before sending ACK,
        // otherwise we would use an old ACKNo
        if (fsm.getState() != TCP_S_SYN_RCVD) {
            // notify
            //tcpAlgorithm->receivedDataAck(old_snd_una);

            // in the receivedDataAck we need the old value
            state->dupacks = 0;

            emit(dupAcksSignal, state->dupacks);
        }

    }

    if (seqLE(ackNo, state->snd_max) && canCloseSubflows()) {
        // Finish after the subflow has processed this packet and its FSM event.
        if (metaCloseTimer == nullptr)
            metaCloseTimer = new cMessage("MPTCP-META-CLOSE");
        if (!metaCloseTimer->isScheduled())
            scheduleAt(simTime(), metaCloseTimer);
        return;
    }

    // Linux checks for pending MPTCP data whenever a valid DATA_ACK leaves
    // connection-level send-window space, even if the DATA_ACK itself did not
    // advance. schedulePacket() performs the equivalent window/data checks.
    if (seqLE(ackNo, state->snd_max))
        packetScheduler->pushPendingData(state->snd_mss);
}

void MpTcpConnection::receivedSynListen(uint32_t seqNo, uint32_t iss)
{
    state->rcv_nxt = seqNo + 1;
    state->rcv_adv = state->rcv_nxt + state->rcv_wnd;

    emit(rcvAdvSignal, state->rcv_adv);

    state->irs = seqNo;
    receiveQueue->init(state->rcv_nxt); // FIXME may init twice...

    state->iss = (unsigned long)fmod(SIMTIME_DBL(simTime()) * 250000.0, 1.0 + (double)(unsigned)0xffffffffUL) & 0xffffffffUL;
    state->snd_una = state->snd_nxt = state->snd_max = state->iss;

    sendQueue->init(state->iss + 1); // + 1 is for SYN
    rexmitQueue->init(state->iss + 1); // + 1 is for SYN
}

void MpTcpConnection::processSynSent(uint32_t seqNo)
{
    state->rcv_nxt = seqNo + 1;
    state->rcv_adv = state->rcv_nxt + state->rcv_wnd;

    emit(rcvAdvSignal, state->rcv_adv);

    state->irs = seqNo;
    receiveQueue->init(state->rcv_nxt);
}

void MpTcpConnection::processSynSentAck(uint32_t seqNo)
{
    state->snd_una = seqNo;
    sendQueue->discardUpTo(state->snd_una);
}

void MpTcpConnection::sendEstablished()
{
    sendEstabIndicationToApp();
}

NetworkInterface *MpTcpConnection::getInterfaceForSubflow(int slot) const
{
    if (ift == nullptr || slot < 0)
        return nullptr;
    // Logical paths can share one access interface (e.g. saved LEO K paths).
    // In that mode retain the meta address and leave output selection to IP.
    if (tcpMain != nullptr && !tcpMain->par("subflowInterfaceBinding").boolValue())
        return nullptr;

    const std::string pppName = "ppp" + std::to_string(slot);
    if (auto *interface = ift->findInterfaceByName(pppName.c_str()))
        return interface;

    return ift->getInterface(slot + 1);
}

L3Address MpTcpConnection::getLocalAddressForSubflow(int slot) const
{
    if (auto *interface = getInterfaceForSubflow(slot)) {
        L3Address address = L3AddressResolver().getAddressFrom(interface, L3AddressResolver::ADDR_IPv4);
        if (!address.isUnspecified())
            return address;
    }

    return localAddr;
}

L3Address MpTcpConnection::getRemoteAddressForSubflow(int slot) const
{
    if (tcpMain != nullptr && tcpMain->hasPar("subflowRemoteAddresses")) {
        const char *addressList = tcpMain->par("subflowRemoteAddresses").stringValue();
        if (addressList != nullptr && addressList[0] != '\0') {
            omnetpp::cStringTokenizer tokenizer(addressList);
            int index = 0;
            while (const char *token = tokenizer.nextToken()) {
                if (index == slot) {
                    L3Address address;
                    L3AddressResolver().tryResolve(token, address);
                    if (address.isUnspecified())
                        throw cRuntimeError(tcpMain, "Cannot resolve subflowRemoteAddresses entry '%s' for subflow %d", token, slot);
                    return address;
                }
                ++index;
            }
            throw cRuntimeError(tcpMain, "subflowRemoteAddresses has no entry for subflow %d", slot);
        }
    }

    return remoteAddr;
}

void MpTcpConnection::assignInterface(SubflowConnection* subflowConn)
{
    auto start = m_subflows.begin(); // Force types to match
    auto it = std::find(start, m_subflows.end(), subflowConn); // @suppress("Function cannot be instantiated")

    if (it != m_subflows.end()) {
        int index = static_cast<size_t>(std::distance(start, it)); // @suppress("Function cannot be instantiated")
        auto interface = getInterfaceForSubflow(index);
        if (interface) {
            subflowConn->setInterfaceId(interface->getInterfaceId());
        }
    }
    else {
        throw cRuntimeError("Error: Subflow not found.");
    }
}

std::unique_ptr<MpTcpPacketScheduler> MpTcpConnection::createPacketScheduler(const char *mode)
{
    auto scheduler = std::make_unique<MpTcpPacketScheduler>(this);
    scheduler->setSchedulingMode(mode);
    return scheduler;
}

void MpTcpConnection::initConnection(TcpOpenCommand *openCmd)
{
    MpTcpConnectionBase::initConnection(openCmd);
    metaRexmitTimer = new cMessage("MPTCP-META-REXMIT");
    metaRemovalTimer = new cMessage("MPTCP-META-REMOVE");
    packetScheduler = createPacketScheduler(par("schedulerMode").stringValue());
    static const simsignal_t signal = registerSignal("mpTcpSchedulerSelected");
    if (hasListeners(signal))
        emit(signal, packetScheduler->getSchedulingMode().c_str());
    flowScheduler.setConnection(this);
    flowScheduler.initialize(
        par("numberOfSubflows").intValue(),
        par("startAllSubflowsAtBeginning").boolValue(),
        par("subflowStartTimes").stringValue()
    );
    ift = check_and_cast<IInterfaceTable *>(findModuleByPath("^.^.interfaceTable"));
}

SubflowConnection *MpTcpConnection::createManagedSubflow(bool isMaster)
{
    auto *transport = dynamic_cast<MpTcp *>(tcpMain);
    if (transport == nullptr)
        throw cRuntimeError("MPTCP flow scheduler requires MpTcp transport");

    return transport->createManagedSubflowConnection(this, isMaster);
}

void MpTcpConnection::updateTotalCwnd(uint32_t, uint32_t)
{
    uint64_t totalCwnd = 0;
    for (SubflowConnection *subflow : m_subflows) {
        auto *subflowAlgorithm = dynamic_cast<TcpPacedFamily *>(subflow->getTcpAlgorithm());
        if (subflowAlgorithm != nullptr)
            totalCwnd += subflowAlgorithm->getCwnd();
    }

    auto *metaAlgorithm = check_and_cast<MpTcpFamily *>(tcpAlgorithm);
    metaAlgorithm->setTotalCwnd(static_cast<uint32_t>(std::min(
            totalCwnd, static_cast<uint64_t>(std::numeric_limits<uint32_t>::max()))));
}

}
}
