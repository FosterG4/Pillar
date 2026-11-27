/*
   +----------------------------------------------------------------------+
   | Pillar WAF - in-process WAF/RASP accelerator for PHP                 |
   +----------------------------------------------------------------------+
*/

#ifndef PHP_PILLAR_WAF_H
#define PHP_PILLAR_WAF_H

#define PHP_PILLAR_WAF_VERSION "0.1.0"

extern zend_module_entry pillar_waf_module_entry;
#define phpext_pillar_waf_ptr &pillar_waf_module_entry

#endif /* PHP_PILLAR_WAF_H */
