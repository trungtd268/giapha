/**
 * Vietnamese Kinship (Xưng Hô) resolver between any two members in a Gia Phả tree
 */
(function (global) {
  'use strict';

  function getBloodAnchor(person, byId) {
    if (!person) return null;
    if (person.role !== 'spouse') return person;
    const sp = (person.spouseIds || []).map((id) => byId.get(id)).find((s) => s && s.role !== 'spouse');
    return sp || person;
  }

  function getAncestorChain(person, byId) {
    const chain = [];
    const seen = new Set();
    let cur = person;
    while (cur && !seen.has(cur.id)) {
      seen.add(cur.id);
      chain.push(cur);
      cur = cur.parentId ? byId.get(cur.parentId) : null;
    }
    return chain;
  }

  function isOlder(p1, p2) {
    if (p1.birthYear && p2.birthYear && p1.birthYear !== p2.birthYear) {
      return p1.birthYear < p2.birthYear;
    }
    return (p1.birthOrder || 99) < (p2.birthOrder || 99);
  }

  function describeDirect(dist, olderGender, side, isSpouse) {
    // older is ancestor of younger
    const suffix = side === 'noi' ? 'nội' : side === 'ngoai' ? 'ngoại' : '';
    if (dist === 1) {
      return {
        senior: olderGender === 'male' ? (isSpouse ? 'Bố chồng / Bố vợ' : 'Bố (Cha)') : (isSpouse ? 'Mẹ chồng / Mẹ vợ' : 'Mẹ'),
        junior: isSpouse ? 'Con dâu / Con rể' : 'Con'
      };
    }
    if (dist === 2) {
      return {
        senior: `${olderGender === 'male' ? 'Ông' : 'Bà'} ${suffix}`.trim(),
        junior: `Cháu ${suffix}`.trim()
      };
    }
    if (dist === 3) {
      return {
        senior: `Cụ ${olderGender === 'male' ? 'ông' : 'bà'}`,
        junior: 'Chắt'
      };
    }
    if (dist === 4) {
      return {
        senior: 'Kỵ (Cố)',
        junior: 'Chút (Chít)'
      };
    }
    return {
      senior: `Tổ tiên đời trên (${dist} đời)`,
      junior: `Hậu duệ (${dist} đời sau)`
    };
  }

  function calculateKinship(personA, personB, members) {
    const byId = new Map(members.map((m) => [m.id, m]));
    if (!personA || !personB) return null;
    if (personA.id === personB.id) {
      return {
        same: true,
        summary: 'Cùng một người',
        aCallsB: 'Bản thân',
        bCallsA: 'Bản thân',
        lca: personA,
        pathA: [personA],
        pathB: [personB],
        side: 'Trùng nhau'
      };
    }

    // Direct spouse check
    if ((personA.spouseIds || []).includes(personB.id)) {
      const aMale = personA.gender === 'male';
      return {
        same: false,
        summary: 'Vợ chồng (Phu thê)',
        aCallsB: aMale ? 'Vợ (Em / Mình)' : 'Chồng (Anh / Mình)',
        bCallsA: aMale ? 'Chồng (Anh / Mình)' : 'Vợ (Em / Mình)',
        lca: null,
        pathA: [personA],
        pathB: [personB],
        side: 'Phu thê',
        note: `${personA.fullName} và ${personB.fullName} là vợ chồng trong gia đình.`
      };
    }

    const aAnchor = getBloodAnchor(personA, byId);
    const bAnchor = getBloodAnchor(personB, byId);
    const aIsSpouse = personA.role === 'spouse' && aAnchor.id !== personA.id;
    const bIsSpouse = personB.role === 'spouse' && bAnchor.id !== personB.id;

    const chainA = getAncestorChain(aAnchor, byId);
    const chainB = getAncestorChain(bAnchor, byId);
    const bIndexMap = new Map(chainB.map((m, idx) => [m.id, idx]));

    let lca = null;
    let dA = -1;
    let dB = -1;
    for (let i = 0; i < chainA.length; i++) {
      if (bIndexMap.has(chainA[i].id)) {
        lca = chainA[i];
        dA = i;
        dB = bIndexMap.get(chainA[i].id);
        break;
      }
    }

    if (!lca) {
      return {
        same: false,
        summary: 'Chưa nối cùng nhánh tổ tiên',
        aCallsB: 'Người trong họ / Họ hàng',
        bCallsA: 'Người trong họ / Họ hàng',
        lca: null,
        pathA: chainA,
        pathB: chainB,
        side: 'Chưa liên kết',
        note: 'Hai thành viên này hiện chưa có tổ tiên chung trong dữ liệu cây gia phả.'
      };
    }

    const pathA = chainA.slice(0, dA + 1);
    const pathB = chainB.slice(0, dB + 1);

    // Determine paternal (nội) vs maternal (ngoại) relative to the younger branch
    let side = 'noi';
    let sideLabel = 'Họ nội';
    if (dA > 0 && pathA[dA - 1].gender === 'female' && dB > dA) {
      side = 'ngoai';
      sideLabel = 'Họ ngoại';
    } else if (dB > 0 && pathB[dB - 1].gender === 'female' && dA > dB) {
      side = 'ngoai';
      sideLabel = 'Họ ngoại';
    } else if (dA === dB && dA > 1) {
      const aThroughF = pathA[dA - 1]?.gender === 'female';
      const bThroughF = pathB[dB - 1]?.gender === 'female';
      if (aThroughF || bThroughF) {
        side = 'ngoai';
        sideLabel = 'Nhánh cô / dì (họ ngoại / thúc bá)';
      }
    }

    let aCallsB = '';
    let bCallsA = '';
    let summary = '';
    let note = '';

    const diff = dA - dB;

    if (dA === 0 && dB > 0) {
      // A (or spouse) is ancestor of B
      const res = describeDirect(dB, personA.gender, dB === 2 ? (pathB[1].gender === 'female' ? 'ngoai' : 'noi') : side, bIsSpouse);
      aCallsB = res.junior;
      bCallsA = res.senior;
      summary = `${res.senior} — ${res.junior}`;
      note = `${aAnchor.fullName} là tiền bối cách ${dB} đời của ${bAnchor.fullName}.`;
    } else if (dB === 0 && dA > 0) {
      const res = describeDirect(dA, personB.gender, dA === 2 ? (pathA[1].gender === 'female' ? 'ngoai' : 'noi') : side, aIsSpouse);
      aCallsB = res.senior;
      bCallsA = res.junior;
      summary = `${res.senior} — ${res.junior}`;
      note = `${bAnchor.fullName} là tiền bối cách ${dA} đời của ${aAnchor.fullName}.`;
    } else if (diff === 0) {
      // Same generation
      if (dA === 1) {
        // Siblings!
        const aOld = isOlder(aAnchor, bAnchor);
        aCallsB = aOld ? 'Em' : (personB.gender === 'male' ? 'Anh' : 'Chị');
        bCallsA = aOld ? (personA.gender === 'male' ? 'Anh' : 'Chị') : 'Em';
        if (aIsSpouse) bCallsA = aOld ? (personA.gender === 'male' ? 'Anh rể' : 'Chị dâu') : (personA.gender === 'male' ? 'Em rể' : 'Em dâu');
        if (bIsSpouse) aCallsB = aOld ? (personB.gender === 'male' ? 'Em rể' : 'Em dâu') : (personB.gender === 'male' ? 'Anh rể' : 'Chị dâu');
        summary = aIsSpouse || bIsSpouse ? 'Anh chị em dâu/rể' : 'Anh chị em ruột';
        note = `Cùng là con của ${lca.fullName}.`;
      } else {
        // Cousins (Anh chị em họ) - in Vietnamese tradition, branch seniority overrides age!
        const aTop = pathA[dA - 1];
        const bTop = pathB[dB - 1];
        const aBranchOlder = isOlder(aTop, bTop);
        const rel = dA === 2 ? 'họ (con chú con bác)' : 'họ xa';
        aCallsB = aBranchOlder ? 'Em họ' : (personB.gender === 'male' ? 'Anh họ' : 'Chị họ');
        bCallsA = aBranchOlder ? (personA.gender === 'male' ? 'Anh họ' : 'Chị họ') : 'Em họ';
        if (bIsSpouse) aCallsB += personB.gender === 'male' ? ' rể' : ' dâu';
        if (aIsSpouse) bCallsA += personA.gender === 'male' ? ' rể' : ' dâu';
        summary = `Anh chị em ${rel}`;
        note = `Trong gia tộc Việt, thứ bậc anh/chị/em họ xét theo vai vế nhánh trên: ${aTop.fullName} là ${aBranchOlder ? 'anh/chị' : 'em'} của ${bTop.fullName}.`;
      }
    } else {
      // Different generations (uncle/aunt - nephew/niece, granduncle, etc.)
      const aSenior = dA < dB;
      const seniorPerson = aSenior ? personA : personB;
      const seniorAnchor = aSenior ? aAnchor : bAnchor;
      const seniorIsSpouse = aSenior ? aIsSpouse : bIsSpouse;
      const seniorTop = aSenior ? pathA[dA - 1] : pathB[dB - 1];
      const juniorTop = aSenior ? pathB[dB - 1] : pathA[dA - 1];
      const gap = Math.abs(diff);

      let seniorTitle = '';
      if (gap === 1) {
        const seniorBranchOlder = isOlder(seniorTop, juniorTop);
        if (seniorIsSpouse) {
          if (seniorAnchor.gender === 'male') {
            seniorTitle = seniorBranchOlder ? 'Bác gái' : 'Thím';
          } else {
            seniorTitle = seniorAnchor.parentId && seniorTop.gender === 'female' ? (seniorBranchOlder ? 'Bác rể' : 'Chú / Dượng') : 'Chú / Bác rể';
          }
          if (seniorAnchor.id === seniorTop.id && seniorTop.gender === 'female') {
            seniorTitle = seniorPerson.gender === 'male' ? (seniorBranchOlder ? 'Bác rể' : 'Dượng (Chú rể)') : 'Cô / Dì';
          } else if (seniorAnchor.gender === 'male' && seniorPerson.gender === 'female') {
            seniorTitle = seniorBranchOlder ? 'Bác gái' : 'Thím';
          }
        } else {
          if (seniorPerson.gender === 'male') {
            seniorTitle = seniorBranchOlder ? 'Bác' : 'Chú';
            if (juniorTop.gender === 'female') seniorTitle = 'Cậu';
          } else {
            seniorTitle = seniorBranchOlder ? (juniorTop.gender === 'female' ? 'Dì / Bác' : 'Cô / Bác gái') : (juniorTop.gender === 'female' ? 'Dì' : 'Cô');
          }
        }
        summary = `${seniorTitle} — Cháu`;
        if (aSenior) {
          aCallsB = 'Cháu';
          bCallsA = seniorTitle;
        } else {
          aCallsB = seniorTitle;
          bCallsA = 'Cháu';
        }
        note = `Tổ tiên chung gần nhất là ${lca.fullName} (chênh ${gap} đời).`;
      } else if (gap === 2) {
        const seniorTitle2 = seniorPerson.gender === 'male' ? 'Ông (Bác/Chú)' : 'Bà (Cô/Bác)';
        summary = `${seniorTitle2} — Cháu`;
        if (aSenior) {
          aCallsB = 'Cháu';
          bCallsA = seniorTitle2;
        } else {
          aCallsB = seniorTitle2;
          bCallsA = 'Cháu';
        }
        note = `Chênh nhau ${gap} đời qua tổ tiên chung ${lca.fullName}.`;
      } else {
        const seniorTitle3 = `${seniorPerson.gender === 'male' ? 'Cụ ông' : 'Cụ bà'} (vai trên ${gap} đời)`;
        summary = `${seniorTitle3} — Chắt / Hậu duệ`;
        if (aSenior) {
          aCallsB = 'Chắt / Cháu';
          bCallsA = seniorTitle3;
        } else {
          aCallsB = seniorTitle3;
          bCallsA = 'Chắt / Cháu';
        }
        note = `Chênh nhau ${gap} đời qua tổ tiên chung ${lca.fullName}.`;
      }
    }

    return {
      same: false,
      summary,
      aCallsB,
      bCallsA,
      lca,
      pathA,
      pathB,
      side: sideLabel,
      note
    };
  }

  global.Kinship = { calculateKinship };
})(window);
