/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isValidOrderLinesData (data: string): boolean {
  if (typeof data !== 'string') return false

  // Block square brackets and backslashes to prevent dynamic property access and escape bypasses
  if (data.includes('[') || data.includes(']') || data.includes('\\')) {
    return false
  }

  const blockedKeywords = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'require',
    'import',
    'exec',
    'spawn',
    'global',
    'Function',
    'Reflect',
    'Symbol',
    'getPrototypeOf',
    'Object',
    'defineProperty',
    'defineProperties',
    'getOwnPropertyNames',
    'child_process',
    'eval',
    'arguments',
    'caller',
    'callee',
    'toString',
    'valueOf',
    'Proxy',
    'Map',
    'Set',
    'WeakMap',
    'WeakSet',
    'Promise',
    '__defineGetter__',
    '__defineSetter__',
    '__lookupGetter__',
    '__lookupSetter__'
  ]

  const lowerData = data.toLowerCase()
  for (const keyword of blockedKeywords) {
    if (lowerData.includes(keyword)) {
      return false
    }
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      if (!isValidOrderLinesData(orderLinesData)) {
        res.status(400)
        next(new Error('Blocked by security policy: unsafe order lines data detected.'))
        return
      }
      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
