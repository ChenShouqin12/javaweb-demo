package com.shiguang.takeout.service;

import com.shiguang.takeout.common.BusinessException;
import com.shiguang.takeout.common.JwtUtil;
import com.shiguang.takeout.dto.AdminLoginDTO;
import com.shiguang.takeout.dto.PasswordDTO;
import com.shiguang.takeout.entity.Employee;
import com.shiguang.takeout.mapper.EmployeeMapper;
import com.shiguang.takeout.vo.AdminLoginVO;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 管理端账号业务：登录、新增账号、改密码
 */
@Service
@RequiredArgsConstructor
public class EmployeeService {

    /** 新增账号时的默认密码 */
    private static final String DEFAULT_PASSWORD = "123456";

    /** 同一账号 5 分钟内失败 5 次即锁定 */
    private static final int FAIL_LIMIT = 5;
    private static final long FAIL_WINDOW_MS = 5 * 60 * 1000L;
    /** 登录失败记录：username -> 最近失败时间戳队列（毫秒） */
    private final ConcurrentHashMap<String, Deque<Long>> failRecords = new ConcurrentHashMap<>();

    private final EmployeeMapper employeeMapper;
    private final BCryptPasswordEncoder passwordEncoder;
    private final JwtUtil jwtUtil;

    /**
     * 登录：四道关卡，缺一不可
     *
     * ① 账号存在吗
     * ② 密码对得上吗
     * ③ 账号被停用了吗
     * ④ 签发令牌
     *
     * 注意 ① 和 ② 的报错文案完全一样 —— 这是刻意的。
     * 如果 ① 提示「账号不存在」、② 提示「密码错误」，攻击者就能靠报错差异
     * 一个个试出哪些账号是真实存在的（这叫「账号枚举」）。
     */
    public AdminLoginVO login(AdminLoginDTO dto) {
        // 0. 先看是否已被锁定：5 分钟窗口内失败满 5 次
        String username = dto.getUsername().trim();
        if (recentFails(username) >= FAIL_LIMIT) {
            throw new BusinessException("账号已被锁定，请 5 分钟后再试");
        }

        // ① 查账号
        Employee employee = employeeMapper.getByUsername(username);
        if (employee == null) {
            recordFail(username);
            throw new BusinessException("账号或密码错误");
        }

        // ② 校验密码：不是解密比对，而是把明文再算一遍哈希，比较结果
        if (!passwordEncoder.matches(dto.getPassword(), employee.getPassword())) {
            int fails = recordFail(username);
            if (fails >= FAIL_LIMIT) {
                throw new BusinessException("账号或密码错误次数过多，已锁定 5 分钟");
            }
            throw new BusinessException("账号或密码错误");
        }

        // 密码正确，清空失败记录
        clearFails(username);

        // ③ 校验状态：密码对了，但账号可能已被管理员停用
        if (employee.getStatus() != null && employee.getStatus() == 0) {
            throw new BusinessException("该账号已被禁用，请联系管理员");
        }

        // ④ 签发令牌。用管理端密钥签名，用户端接口验不过
        String token = jwtUtil.createAdminToken(employee.getId(), employee.getUsername(), employee.getName());
        return new AdminLoginVO(token, employee.getId(), employee.getUsername(), employee.getName(), employee.getRole());
    }

    /** 统计 5 分钟窗口内的失败次数，顺带清理过期记录 */
    private int recentFails(String username) {
        Deque<Long> times = failRecords.get(username);
        if (times == null) {
            return 0;
        }
        long now = System.currentTimeMillis();
        synchronized (times) {
            while (!times.isEmpty() && now - times.peekFirst() > FAIL_WINDOW_MS) {
                times.pollFirst();
            }
            return times.size();
        }
    }

    /** 记一次失败，返回窗口内累计失败次数 */
    private int recordFail(String username) {
        Deque<Long> times = failRecords.computeIfAbsent(username, k -> new ArrayDeque<>());
        long now = System.currentTimeMillis();
        synchronized (times) {
            while (!times.isEmpty() && now - times.peekFirst() > FAIL_WINDOW_MS) {
                times.pollFirst();
            }
            times.addLast(now);
            return times.size();
        }
    }

    /** 成功登录后清空失败记录 */
    private void clearFails(String username) {
        failRecords.remove(username);
    }

    /** 查当前登录人。返回前把密码哈希抹掉，避免跟着响应泄露出去 */
    public Employee getById(Long id) {
        Employee e = employeeMapper.getById(id);
        if (e != null) {
            e.setPassword(null);
        }
        return e;
    }

    /**
     * 新增账号（管理端的「注册」）
     *
     * 三个关键动作：
     *   1. 查重 —— 应用层先挡一次
     *   2. encode —— 明文转哈希，绝不明文入库
     *   3. 兜底 —— 数据库唯一索引 uk_employee_username 挡住并发插入
     */
    public void save(Employee employee) {
        if (!StringUtils.hasText(employee.getUsername())) {
            throw new BusinessException("请输入登录账号");
        }
        if (!StringUtils.hasText(employee.getName())) {
            throw new BusinessException("请输入姓名");
        }
        if (employeeMapper.countByUsername(employee.getUsername().trim(), null) > 0) {
            throw new BusinessException("账号已存在，请更换");
        }

        // 没填密码就用默认密码
        String raw = StringUtils.hasText(employee.getPassword()) ? employee.getPassword() : DEFAULT_PASSWORD;

        employee.setUsername(employee.getUsername().trim());
        // ★ 核心：明文 → BCrypt 哈希。同一个密码每次 encode 结果都不同（因为盐随机）
        employee.setPassword(passwordEncoder.encode(raw));
        employee.setRole(StringUtils.hasText(employee.getRole()) ? employee.getRole() : "EMPLOYEE");
        employee.setStatus(employee.getStatus() == null ? 1 : employee.getStatus());

        employeeMapper.insert(employee);
    }

    /**
     * 修改密码
     *
     * 必须先验原密码，否则令牌被盗后攻击者可以直接改密占号。
     */
    public void changePassword(Long id, PasswordDTO dto) {
        Employee employee = employeeMapper.getById(id);
        if (employee == null) {
            throw new BusinessException("账号不存在");
        }
        if (!passwordEncoder.matches(dto.getOldPassword(), employee.getPassword())) {
            throw new BusinessException("原密码不正确");
        }
        if (dto.getNewPassword().length() < 6) {
            throw new BusinessException("新密码至少 6 位");
        }

        Employee update = new Employee();
        update.setId(id);
        update.setPassword(passwordEncoder.encode(dto.getNewPassword()));
        employeeMapper.update(update);
    }
}
