#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dns_table.h"
#include "dns_parser.h"

// 定义全局变量
DNS_Record *dns_table = NULL;
int record_count = 0;

void load_dns_table(const char *filename) {
    FILE *fp = fopen(filename, "r");
    if (!fp) {
        fprintf(stderr, "打开DNS表文件失败: %s\n", filename);
        perror("错误原因");
        return;
    }

    if (dns_table == NULL) {
        dns_table = malloc(MAX_RECORDS * sizeof(DNS_Record));
    }
    
    if (dns_table == NULL) {
        perror("为DNS表分配内存失败");
        fclose(fp);
        return;
    }

    printf("开始加载DNS表文件: %s\n", filename);  // 添加日志
    record_count = 0;  // 确保计数器从0开始

    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL && record_count < MAX_RECORDS) {
        //1. 移除换行符
        line[strcspn(line, "\n")] = '\0';

        //2. 跳过注释和空行
        if (line[0] == '#' || line[0] == '\0') {
            continue;
        }

        printf("正在处理行: %s\n", line);  // 添加日志

        char domain[256];      // 域名，最大长度256字符
        char type_str[10];     // 类型字符串，最大长度10字符
        char value[256];       // IP地址，最大长度256字符
        int preference = 0;    // MX记录的优先级

        //3. 尝试解析前两个字段：域名和可能的类型/值
        int num_parsed = sscanf(line, "%255s %9s", domain, type_str);

        if (num_parsed >= 2) {

            //4. 检查第二个字段是否看起来像一个已知的类型字符串
            if (strcmp(type_str, "A") == 0 || strcmp(type_str, "AAAA") == 0 || 
                strcmp(type_str, "PTR") == 0 || strcmp(type_str, "MX") == 0) {

                //5. 格式：域名 类型 值 [MX的优先级]
                if (strcmp(type_str, "MX") == 0) {
                     num_parsed = sscanf(line, "%255s %9s %d %255s", domain, type_str, &preference, value);
                     if (num_parsed == 4) {
                         dns_table[record_count].type = DNS_TYPE_MX;
                         strncpy(dns_table[record_count].domain, domain, sizeof(dns_table[0].domain) - 1);
                         dns_table[record_count].domain[sizeof(dns_table[0].domain) - 1] = '\0';
                         dns_table[record_count].preference = preference;
                         strncpy(dns_table[record_count].ip, value, sizeof(dns_table[0].ip) - 1);
                         dns_table[record_count].ip[sizeof(dns_table[0].ip) - 1] = '\0';
                         printf("已加载MX记录: %s -> %s (优先级: %d)\n", 
                                dns_table[record_count].domain, 
                                dns_table[record_count].ip, 
                                dns_table[record_count].preference);
                         record_count++;
                     }
                }
                else { 
                    // A, AAAA, PTR
                    num_parsed = sscanf(line, "%255s %9s %255s", domain, type_str, value);
                    if (num_parsed == 3) {
                         strncpy(dns_table[record_count].domain, domain, sizeof(dns_table[0].domain) - 1);
                         dns_table[record_count].domain[sizeof(dns_table[0].domain) - 1] = '\0';
                         strncpy(dns_table[record_count].ip, value, sizeof(dns_table[0].ip) - 1);
                         dns_table[record_count].ip[sizeof(dns_table[0].ip) - 1] = '\0';
                         dns_table[record_count].preference = 0;

                         if (strcmp(type_str, "A") == 0) {
                             dns_table[record_count].type = DNS_TYPE_A;
                             printf("已加载A记录: %s -> %s\n", 
                                    dns_table[record_count].domain, 
                                    dns_table[record_count].ip);
                         }
                         else if (strcmp(type_str, "AAAA") == 0) {
                             dns_table[record_count].type = DNS_TYPE_AAAA;
                             printf("已加载AAAA记录: %s -> %s\n", 
                                    dns_table[record_count].domain, 
                                    dns_table[record_count].ip);
                         }
                         else if (strcmp(type_str, "PTR") == 0) {
                             dns_table[record_count].type = DNS_TYPE_PTR;
                             printf("已加载PTR记录: %s -> %s\n", 
                                    dns_table[record_count].domain, 
                                    dns_table[record_count].ip);
                         }
                         
                         record_count++;
                    }
                }
            } 
            else { 
                //6. 第二个字段不是已知的类型字符串。
                // 假设格式是'域名 ip'（A记录）
                dns_table[record_count].type = DNS_TYPE_A;
                strncpy(dns_table[record_count].domain, domain, sizeof(dns_table[0].domain) - 1);
                dns_table[record_count].domain[sizeof(dns_table[0].domain) - 1] = '\0';
                strncpy(dns_table[record_count].ip, type_str, sizeof(dns_table[0].ip) - 1);
                dns_table[record_count].ip[sizeof(dns_table[0].ip) - 1] = '\0';
                dns_table[record_count].preference = 0;
                printf("已加载A记录(隐式): %s -> %s\n", 
                       dns_table[record_count].domain, 
                       dns_table[record_count].ip);
                record_count++;
            }
        }
    }
    fclose(fp);
    printf("从 %s 加载了 %d 条DNS记录\n", filename, record_count);
}

// 查找DNS记录
DNS_Record* lookup_record(const char* domain, int type) {
    printf("正在查找记录 - 域名: %s, 类型: %d, 当前记录总数: %d\n", domain, type, record_count);
    
    for (int i = 0; i < record_count; i++) {
//        printf("比较记录 %d: 域名=%s, 类型=%d\n", i, dns_table[i].domain, dns_table[i].type);
        if (strcmp(dns_table[i].domain, domain) == 0 && dns_table[i].type == type) {
            printf("找到匹配记录！IP: %s\n", dns_table[i].ip);
            return &dns_table[i];
        }
    }
    
    printf("未找到匹配记录\n");
    return NULL;
}