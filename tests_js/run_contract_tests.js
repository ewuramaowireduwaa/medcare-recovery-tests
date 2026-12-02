// Contract tests runnable without Foundry: compiles the contracts with solc 0.8.20,
// deploys them to an in-process Ganache chain and checks the security properties.
//   cd tests_js && npm install && node run_contract_tests.js
const fs = require('fs'), path = require('path');
const solc = require('solc');
const ganache = require('ganache');
const { ethers } = require('ethers');

const FUZZ = 500;
function compile(file, name) {
  const src = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
  const out = JSON.parse(solc.compile(JSON.stringify({
    language: 'Solidity', sources: { f: { content: src } },
    settings: { optimizer: { enabled: false }, outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } } }
  })));
  if (out.errors && out.errors.some(e => e.severity === 'error')) throw new Error(JSON.stringify(out.errors, null, 1));
  const c = out.contracts.f[name];
  return { abi: c.abi, bytecode: '0x' + c.evm.bytecode.object };
}
const rnd = () => ethers.Wallet.createRandom();
async function expectRevert(conn, method, args, msg) {
  try { await conn[method].staticCall(...args); } catch (e) {
    const txt = [e.reason, e.shortMessage, e.message, JSON.stringify(e, (k, v) => typeof v === 'bigint' ? v.toString() : v)].join(' ');
    return txt.includes(msg);
  }
  return false;
}

(async () => {
  const provider = new ethers.BrowserProvider(ganache.provider({ logging: { quiet: true }, wallet: { totalAccounts: 1, defaultBalance: 100000 }, chain: { allowUnlimitedContractSize: true } }));
  const funder = await provider.getSigner(0);
  const fund = async (w) => { const t = await funder.sendTransaction({ to: w.address, value: ethers.parseEther('10') }); await t.wait(); return w.connect(provider); };
  const results = [];
  const check = (name, ok) => { results.push([name, ok]); console.log(name.padEnd(62), ok ? 'PASS' : 'FAIL'); };
  const digest = (id, nk, n) => ethers.solidityPackedKeccak256(['address', 'address', 'uint256'], [id, nk, n]);
  const sign = (w, id, nk, n) => w.signMessage(ethers.getBytes(digest(id, nk, n)));

  // ---------- MedCareRecovery (deployed design) ----------
  const R = compile('src/MedCareRecovery.sol', 'MedCareRecovery');
  const deployerW = await fund(rnd());
  const deployer = new ethers.NonceManager(deployerW);
  const rec = await (await new ethers.ContractFactory(R.abi, R.bytecode, deployer).deploy()).waitForDeployment();
  const patient = await fund(rnd()), recKey = rnd(), thief = patient; // thief holds the LIVE identity key
  const attacker = rnd();
  const regRcpt = await (await rec.connect(patient).register(recKey.address)).wait();
  console.log('gas register =', regRcpt.gasUsed.toString());
  const newKey = rnd();
  const sigOk = await sign(recKey, patient.address, newKey.address, 1);
  const recRcpt = await (await rec.connect(deployer).recover(patient.address, newKey.address, 1, sigOk)).wait();
  console.log('gas recover  =', recRcpt.gasUsed.toString());
  check('Valid recovery signed by recovery key succeeds', (await rec.activeKey(patient.address)) === newKey.address);
  check('Anyone may submit; authority is the signature (relayer)', recRcpt.from === deployerW.address);
  check('Replay of accepted request reverts', await expectRevert(rec.connect(deployer), 'recover', [patient.address, newKey.address, 1, sigOk], 'Replay: nonce used'));

  // fresh patient for takeover tests
  const p2 = await fund(rnd()), rk2 = rnd();
  await (await rec.connect(p2).register(rk2.address)).wait();
  check('Unregistered identity rejected', await expectRevert(rec, 'recover', [attacker.address, newKey.address, 1, sigOk], 'Unknown identity'));
  check('Double registration rejected', await expectRevert(rec.connect(p2), 'register', [rk2.address], 'Already registered'));
  check('Malformed signature length rejected', await expectRevert(rec, 'recover', [p2.address, newKey.address, 9, '0x1234'], 'Bad signature length'));
  // registration front-running: attacker registering only binds the attacker's own identity
  const victim = await fund(rnd()), att = await fund(rnd());
  await (await rec.connect(att).register(rnd().address)).wait();
  await (await rec.connect(victim).register(rnd().address)).wait();
  check('Registration front-running binds only own identity', (await rec.recoveryKeyOf(victim.address)) !== att.address);

  let okThief = true, okAtt = true, okReplay = true;
  for (let i = 0; i < FUZZ; i++) {
    const nk = rnd().address, n = BigInt(ethers.hexlify(ethers.randomBytes(8)));
    // device thief: signs with the stolen LIVE identity key
    okThief &&= await expectRevert(rec, 'recover', [p2.address, nk, n, await sign(p2, p2.address, nk, n)], 'not the recovery key');
    // random attacker key
    okAtt &&= await expectRevert(rec, 'recover', [p2.address, nk, n, await sign(attacker, p2.address, nk, n)], 'not the recovery key');
  }
  check(`Device thief with live identity key rejected (fuzz x${FUZZ})`, okThief);
  check(`Unauthorised signer rejected (fuzz x${FUZZ})`, okAtt);
  for (let i = 0; i < 100; i++) {
    const nk = rnd().address, n = BigInt(ethers.hexlify(ethers.randomBytes(8)));
    await (await rec.connect(deployer).recover(p2.address, nk, n, await sign(rk2, p2.address, nk, n))).wait();
    const nk2 = rnd().address;
    okReplay &&= await expectRevert(rec, 'recover', [p2.address, nk2, n, await sign(rk2, p2.address, nk2, n)], 'Replay: nonce used');
  }
  check('Reused nonce rejected even with a fresh valid signature (x100)', okReplay);

  // ---------- Rotation extension ----------
  const X = compile('extensions/MedCareRecoveryRotation.sol', 'MedCareRecoveryRotation');
  const rot = await (await new ethers.ContractFactory(X.abi, X.bytecode, deployer).deploy()).waitForDeployment();
  const addr = await rot.getAddress(), chainId = (await provider.getNetwork()).chainId;
  const p3 = await fund(rnd()), rkA = rnd(), rkB = rnd(), nk3 = rnd();
  const r3 = await (await rot.connect(p3).register(rkA.address)).wait();
  const dg = (nk, nrk, n) => ethers.solidityPackedKeccak256(['uint256', 'address', 'address', 'address', 'address', 'uint256'], [chainId, addr, p3.address, nk, nrk, n]);
  const sg = rkA.signMessage(ethers.getBytes(dg(nk3.address, rkB.address, 1)));
  const rr = await (await rot.connect(deployer).recover(p3.address, nk3.address, rkB.address, 1, await sg)).wait();
  console.log('gas register (ext) =', r3.gasUsed.toString(), ' gas recover with rotation =', rr.gasUsed.toString());
  check('Rotation: recovery commits the fresh recovery key', (await rot.recoveryKey(p3.address)) === rkB.address);
  const nk4 = rnd();
  check('Rotation: the OLD recovery key is useless after recovery',
    await expectRevert(rot, 'recover', [p3.address, nk4.address, rnd().address, 2, await rkA.signMessage(ethers.getBytes(dg(nk4.address, rnd().address, 2)))], 'not the recovery key'));
  // rotate()
  const rkC = rnd();
  const dr = ethers.solidityPackedKeccak256(['uint256', 'address', 'address', 'address', 'uint256'], [chainId, addr, p3.address, rkC.address, 5]);
  await (await rot.connect(deployer).rotate(p3.address, rkC.address, 5, await rkB.signMessage(ethers.getBytes(dr)))).wait();
  check('Standalone rotate() by current recovery key works', (await rot.recoveryKey(p3.address)) === rkC.address);
  // domain separation: a signature for another contract address is rejected
  const bad = ethers.solidityPackedKeccak256(['uint256', 'address', 'address', 'address', 'address', 'uint256'], [chainId, deployerW.address, p3.address, nk4.address, rkB.address, 7]);
  check('Domain separation: signature for another contract rejected',
    await expectRevert(rot, 'recover', [p3.address, nk4.address, rkB.address, 7, await rkC.signMessage(ethers.getBytes(bad))], 'not the recovery key'));

  const failed = results.filter(r => !r[1]);
  console.log(failed.length ? `\n${failed.length} FAILED` : '\nAll checks PASS');
  process.exit(failed.length ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
