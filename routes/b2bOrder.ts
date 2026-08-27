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

function isMalicious (input: string): boolean {
  const lowerInput = input.toLowerCase()
  const forbiddenLower = [
    'this',
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'require',
    'import',
    'child_process',
    'exec',
    'spawn',
    'fork',
    'global',
    'globalthis',
    'eval',
    'mainmodule',
    'fromcharcode',
    'fromcodepoint',
    'object',
    'reflect',
    'proxy',
    'symbol'
  ]

  for (const keyword of forbiddenLower) {
    if (lowerInput.includes(keyword)) {
      return true
    }
  }

  // Check for uppercase Function (case-sensitive) to allow lowercase function
  if (input.includes('Function')) {
    return true
  }

  // Check for escape sequences that can bypass string checks
  if (/\\[xXuU]/.test(input)) {
    return true
  }

  // Check for bracket property access: e.g. obj[prop]
  if (/[a-zA-Z0-9_$\])}'"`]\s*\[/.test(input)) {
    return true
  }

  // Check for computed property names in object literals / destructuring: e.g. {[prop]: val}
  if (/\{[ \t]*\[/.test(input)) {
    return true
  }

  return false
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        JSON.parse(orderLinesData)
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (jsonErr) {
        if (isMalicious(orderLinesData)) {
          next(new Error('Blocked potential sandbox escape / remote code execution attempt.'))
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
