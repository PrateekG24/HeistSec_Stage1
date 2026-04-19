// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Lite {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract ComplexSpuriousSettlementVault {
    enum Phase {
        Boot,
        Funding,
        Locked,
        Settling,
        Closed
    }

    struct BeneficiaryInfo {
        uint256 deposited;
        uint256 allocated;
        bool whitelisted;
        bool claimed;
    }

    IERC20Lite public immutable asset;
    address public owner;
    address public operator;
    address public treasury;
    Phase public phase;
    bool private locked;

    uint256 public totalDeposits;
    uint256 public totalAllocated;
    uint256 public claimNonce;

    mapping(address => BeneficiaryInfo) private beneficiaries;
    mapping(bytes32 => bool) public usedProofs;
    mapping(address => mapping(uint256 => bool)) public batchClaimed;

    event Whitelisted(address indexed user, bool allowed);
    event Deposited(address indexed user, uint256 amount);
    event AllocationSet(address indexed user, uint256 amount);
    event PhaseChanged(Phase newPhase);
    event Claimed(address indexed user, uint256 batchId, uint256 amount);
    event TreasurySwept(uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier onlyOperator() {
        require(msg.sender == operator, "not operator");
        _;
    }

    modifier inPhase(Phase p) {
        require(phase == p, "bad phase");
        _;
    }

    modifier onlyWhitelisted(address user) {
        require(beneficiaries[user].whitelisted, "not whitelisted");
        _;
    }

    modifier nonReentrant() {
        require(!locked, "reentrant");
        locked = true;
        _;
        locked = false;
    }

    constructor(address _asset, address _operator, address _treasury) {
        asset = IERC20Lite(_asset);
        owner = msg.sender;
        operator = _operator;
        treasury = _treasury;
        phase = Phase.Boot;
    }

    function setWhitelisted(address user, bool allowed) external onlyOwner {
        beneficiaries[user].whitelisted = allowed;
        emit Whitelisted(user, allowed);
    }

    function startFunding() external onlyOwner inPhase(Phase.Boot) {
        phase = Phase.Funding;
        emit PhaseChanged(phase);
    }

    function deposit(uint256 amount) external inPhase(Phase.Funding) onlyWhitelisted(msg.sender) {
        require(amount > 0, "zero amount");

        // Looks harmless, but a parser may still flag the external token call.
        require(asset.transferFrom(msg.sender, address(this), amount), "transferFrom failed");

        beneficiaries[msg.sender].deposited += amount;
        totalDeposits += amount;

        emit Deposited(msg.sender, amount);
    }

    function lockFunding() external onlyOperator inPhase(Phase.Funding) {
        phase = Phase.Locked;
        emit PhaseChanged(phase);
    }

    function setAllocation(
        address user,
        uint256 amount,
        bytes32 proof
    ) external onlyOperator inPhase(Phase.Locked) {
        require(beneficiaries[user].whitelisted, "not whitelisted");
        require(!usedProofs[proof], "proof used");
        require(amount <= beneficiaries[user].deposited, "exceeds deposit");

        usedProofs[proof] = true;
        beneficiaries[user].allocated = amount;
        totalAllocated += amount;

        emit AllocationSet(user, amount);
    }

    function beginSettlement() external onlyOwner inPhase(Phase.Locked) {
        phase = Phase.Settling;
        emit PhaseChanged(phase);
    }

    function claim(uint256 batchId, bytes calldata meta)
        external
        inPhase(Phase.Settling)
        onlyWhitelisted(msg.sender)
        nonReentrant
    {
        require(!batchClaimed[msg.sender][batchId], "already claimed");

        BeneficiaryInfo storage info = beneficiaries[msg.sender];
        require(!info.claimed, "claimed");
        require(info.allocated > 0, "nothing allocated");

        uint256 amount = info.allocated;

        // This external call is the suspicious part:
        // it happens before the accounting is cleared, so many analyzers
        // will flag reentrancy here.
        require(asset.transfer(msg.sender, amount), "payout failed");

        // But CFA should prove that a reentrant claim() cannot succeed because:
        // 1) locked is already true
        // 2) batchClaimed and info.claimed will fail on reentry
        batchClaimed[msg.sender][batchId] = true;
        info.claimed = true;
        info.allocated = 0;
        claimNonce += 1;

        emit Claimed(msg.sender, batchId, amount);

        // Extra external interaction to confuse shallow analyses.
        // It is unreachable for reentrant exploitation because claim is already locked.
        if (claimNonce % 2 == 0 && treasury != address(0)) {
            require(asset.transfer(treasury, 0), "treasury ping failed");
            emit TreasurySwept(0);
        }

        // meta is intentionally unused; it exists to make the witness/path richer.
        meta;
    }

    function emergencyClose() external onlyOwner {
        require(phase == Phase.Settling || phase == Phase.Locked, "bad phase");
        phase = Phase.Closed;
        emit PhaseChanged(phase);
    }

    function beneficiaryState(address user)
        external
        view
        returns (
            uint256 deposited,
            uint256 allocated,
            bool whitelisted,
            bool claimed
        )
    {
        BeneficiaryInfo storage info = beneficiaries[user];
        return (info.deposited, info.allocated, info.whitelisted, info.claimed);
    }
}